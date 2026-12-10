import { createHash } from 'node:crypto'

// This gate is not wired to Auto Build. It does not upload, publish, or delete
// anything. An adapter must stage immutable artifacts identified by these
// hashes, then switch its public pointer in a single guarded operation.
const object = (x) => x !== null && typeof x === 'object' && !Array.isArray(x)
const keys = (x) => Object.keys(x).sort().join(',')
const requireSameTargets = (received, expected, label) => {
  if (!object(received) || keys(received) !== keys(expected)) {
    throw new Error(label + ' target set does not match the release policy')
  }
}
const versionPattern = /^v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/
const filePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,180}$/
const targetPattern = /^(?:windows|darwin|linux)-(?:x86_64|aarch64|i686|armv7)$/
const fail = (message) => { throw new Error(message) }

function decodeSignature(signature) {
  if (typeof signature !== 'string' || signature.length > 16384 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(signature)) {
    fail('Invalid updater signature encoding')
  }
  const bytes = Buffer.from(signature, 'base64')
  if (bytes.toString('base64') !== signature) {
    fail('Invalid updater signature encoding')
  }
  return bytes
}

export function prepareStagedUpdater({ policy, candidate, readBundle, verifyBundle, signal }) {
  signal?.throwIfAborted()
  if (!object(policy) || typeof policy.version !== 'string' ||
      !versionPattern.test(policy.version) || !object(policy.targets)) {
    fail('Invalid release policy')
  }
  const base = new URL(policy.assetBase)
  if (base.protocol !== 'https:' || base.username || base.password ||
      base.search || base.hash || !base.pathname.endsWith('/') ||
      base.href !== policy.assetBase) {
    fail('Unsafe release asset base')
  }
  const targets = Object.entries(policy.targets)
  if (targets.length === 0 || targets.length > 16 ||
      new Set(targets.map(([, file]) => typeof file === 'string' ? file.toLowerCase() : file)).size !== targets.length ||
      targets.some(([id, file]) => !targetPattern.test(id) ||
        typeof file !== 'string' || !filePattern.test(file) ||
        file.endsWith('.') || file.toLowerCase() === 'latest.json')) {
    fail('Invalid release targets or filenames')
  }
  if (!object(candidate) || candidate.result !== 'success') {
    fail('Candidate build did not succeed')
  }
  requireSameTargets(candidate.results, policy.targets, 'Build results')
  for (const [id] of targets) {
    if (candidate.results[id] !== 'success') fail('Build did not succeed for ' + id)
  }
  if (!object(candidate.manifest) || candidate.manifest.version !== policy.version) {
    fail('Manifest version does not match the release policy')
  }
  if (candidate.manifest.notes !== undefined && typeof candidate.manifest.notes !== 'string') {
    fail('Invalid manifest notes')
  }
  // Omit pub_date from this prototype until a production adapter chooses and
  // validates one consistently across its staging and release jobs.
  if (candidate.manifest.pub_date !== undefined) fail('Prototype manifest must omit pub_date')
  requireSameTargets(candidate.manifest.platforms, policy.targets, 'Manifest')

  const bundles = []
  const platforms = Object.create(null)
  for (const [id, file] of targets) {
    signal?.throwIfAborted()
    const entry = candidate.manifest.platforms[id]
    const url = new URL(file, base).href
    if (!object(entry) || entry.url !== url) fail('Unexpected asset URL for ' + id)
    const signature = entry.signature
    const envelope = decodeSignature(signature)
    const bundle = readBundle(file)
    if (!Buffer.isBuffer(bundle) || !bundle.length || bundle.length > 512 * 1024 * 1024) {
      fail('Missing, empty, or oversized staged bundle: ' + file)
    }
    // The verifier is a trusted release adapter and must authenticate the
    // actual bytes AND the version in the signed trusted comment.
    if (verifyBundle({ file, bundle, envelope, version: policy.version }) !== true) {
      fail('Signature or signed version did not verify for ' + id)
    }
    const sha256 = createHash('sha256').update(bundle).digest('hex')
    bundles.push(Object.freeze({ target: id, file, sha256 }))
    platforms[id] = { url, signature }
  }
  signal?.throwIfAborted()
  const manifestJson = JSON.stringify({
    version: policy.version,
    ...(candidate.manifest.notes === undefined ? {} : { notes: candidate.manifest.notes }),
    platforms,
  }) + '\n'
  return Object.freeze({ version: policy.version, manifestJson, bundles: Object.freeze(bundles) })
}

export function promoteStagedUpdater({ activate, ...input }) {
  const prepared = prepareStagedUpdater(input)
  input.signal?.throwIfAborted()
  // Never delete old artifacts here; successful publication and later
  // retention cleanup are distinct responsibilities.
  return activate(prepared)
}
