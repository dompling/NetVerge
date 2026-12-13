# NetVerge Stage 8: Rewrite, module and script compatibility plan

Status: development design and 8.1a implementation. Baseline 3f7e0b7 passed all four Windows workflows.
Do not interpret planned formats or examples as already supported.

## 8.1a: one original-request match plan

Keep current v2 rule JSON files and 16-per-type limits unchanged. Build one plan only after
the route-worker verifies admission and the local MITM scope. The admitted exact hostname,
HTTPS port 443 and original normalized path are the match boundary. A rewrite never expands
MITM admission, changes an original lease, or selects a different Mihomo policy.
All header and body matches use the original request path, not a rewritten path. Header
rules accumulate in list order; last matching same-name header wins. The first matching URL
path rule wins. Preserve the raw query without reparsing. No implicit recursive matching.
Response wrappers retain their existing order. Recent request flags and counters retain their
existing semantics. This change does not introduce wildcard, method or regex matching.

8.1b increment 1: add an optional exact HTTP method condition to the existing four
rule types and shared editor, preserving legacy JSON and same original-path semantics.
Absent/null means any method. Supported explicit values: GET, HEAD, POST, PUT, PATCH,
DELETE, OPTIONS. Unknown values fail validation; no widening to an unrestricted match.
Validate via Rust round trip, JavaScript planner/file tests and native Windows TLS
GET positive/negative method-condition probes. No regex engine in this increment.

8.1c: add optional bounded linear-time URL regex (`regex`) across the four existing
rule types and shared editor using an explicit RE2-compatible ASCII Thompson NFA subset
(1..=256 printable ASCII bytes, <= 128 NFA states, group nesting <= 8, counted repeats
<= 16, matched original `https://<host><path>[?<query>]` URL <= 2048 bytes). Reject
backreferences, lookarounds, inline flags, word boundaries, empty groups/branches,
nullable quantifiers and chained quantifiers in both Rust and the Whistle worker.
Keep exact `host` and `allowedHosts` admission unchanged; allow `path: ""` only when
`regex` is present, and AND `path`, `method`, and `regex` against the original URL.

8.1d: normalize all four rewrite phases into typed rule descriptors with stable `id`
(explicit unique `^[a-z0-9][a-z0-9._:-]{0,63}$` or deterministic `<source>:<phase>:<n>`),
validated `source` (`local` or `module:<reverse-domain>`), positive `revision` metadata,
per-phase worker diagnostics (`revision`, `activeRules`, `error`, per-rule `ruleHits`),
and matched rule IDs on recent requests while preserving legacy v1/v2 JSON rollback.

## Native module format: NetVerge YAML (module.yaml)

Decision: NetVerge owns its module syntax. Script API compatibility is independent
of module syntax. Surge .sgmodule is not an accepted module format: NetVerge does not
import, convert or format-match it. No runtime INI interpreter and no Surge module compatibility.

Use a single UTF-8 YAML document named module.yaml, with kind: netverge-module,
explicit integer schema version, unique stable
reverse-domain module ID, independent module version, name, optional description/author,
optional typed parameters, proposed MITM scope, ordered rewrite and script lists,
and explicit permissions. Store activation and approved content digest in separate
local state, not in downloadable module text. Normalize the validated manifest to the
same typed intermediate rule model used by the local editor. No eval, YAML custom
tags, aliases, merge keys, duplicate keys or unknown fields. Bound file size, nesting,
scalar length and list counts before activation. Reject unsupported schema versions.
Show line-numbered diagnostics; do not silently broaden conditions or drop actions.

Illustrative native schema target (not implemented or accepted by the current runtime):
```yaml
kind: netverge-module
schema: 1
id: com.example.api-debug
name: API debug
description: Inspect and modify a test API
version: 1.0.0
author: NetVerge
mitm:
  hostnames:
    - api.example.com
rewrite:
  - id: redirect-api
    type: url
    match:
      host: api.example.com
      path: /v1
    action:
      replace: /v2
  - id: add-header
    type: request-header
    match:
      host: api.example.com
    action:
      set:
        X-Custom-Debug: "true"
scripts:
  - id: modify-response
    type: http-response
    match:
      host: api.example.com
    script: modules/api-debug/debug.js
    requires-body: true
    timeout: 5
```

Proposed semantics:
- A match may contain an exact host, exact path, bounded pattern, method or other
  typed conditions supported by the selected request/response phase. Conditions are
  ANDed; omitted path means any path for the explicit admitted host. No implicit
  unrestricted host or scope expansion. Wildcards require a separately reviewed
  MITM admission design.
- List order is explicit. Stable rule identity is module ID plus local rule ID.
  Header conflicts retain last matching assignment within a phase; URL replacement
  takes the first matching terminal URL action. Match the original admitted request,
  without recursively matching the rewritten URL. Define local/module priority before
  enabling cross-source conflicts. Do not silently override local rules.
- Typed parameters with defaults and validation are proposed. Expand only permitted
  scalar value positions after parsing; never splice arbitrary YAML syntax or executable
  code. Permissions are declarations, not grants. User approval remains separate.
- Module enable/disable affects only that module's rules. Hostnames are proposals;
  activation requiring wider MITM scope goes through the existing consent transaction.
  [Rule] equivalent routing additions, if developed, use a separately reviewed Mihomo
  integration. Do not allow proxy/core settings, CA replacement, disabled TLS verification
  or arbitrary egress selection from the module.

## Active-profile discovery and path resolution

Decision: use ordinary YAML files named exactly module.yaml, no .nvmodule extension.
Identify manifests by kind: netverge-module and supported schema. Discover all
module.yaml manifests recursively beneath the active configuration's dedicated root,
including a root-level module.yaml if present. The modules/ subdirectory is a
recommended convention, not a mandatory discovery boundary. Do not scan the
application home, shared profiles/ parent, or another profile's root.

Current source (config/profiles.rs and utils/dirs.rs) stores profile files under a
shared profiles directory and resolves the current profile by UID. Before enabling
module discovery, introduce a dedicated profile workspace keyed by stable validated
profile UID. Proposed layout:

```text
profiles/
  <profile-uid>/
    config.yaml
    modules/
      api-debug/
        module.yaml
        debug.js
      rewrite/
        module.yaml
    scripts/
      common.js
    assets/
      mock.json
```

The directory containing the active profile's source config.yaml is the only base
for module asset references, regardless of the declaring manifest's nesting.
For example, modules/api-debug/debug.js, scripts/common.js, and assets/mock.json
all resolve from the configuration root, not from the module.yaml directory,
the process working directory, or the generated runtime configuration location.
Use forward-slash relative paths in manifests on all platforms. Reject absolute
paths, drive-relative paths, UNC paths, traversal components, symlinks/reparse
points and canonical paths escaping the profile root. Shared scripts within a
profile are allowed, but the approved digest must include every referenced asset.
Use bounded directory scanning with deterministic normalized relative-path order;
user-defined module order takes precedence, duplicate IDs are errors. Skip links
and application-owned staging/backup locations. Bound depth, number and aggregate
size of manifests/assets. Do not activate unknown or malformed manifests.

Maintain a migration plan for flat legacy profile files without losing stable UID,
subscription metadata, existing selected proxy state or rollback. A remote
subscription refresh updates only the owned config file, not adjacent local modules.
Do not treat a remote profile URL or its text as permission to download/execute
neighboring files. Keep module activation and approved revisions per profile UID.
On a validated profile switch, commit the new profile's approved module snapshot
with the configuration transition, remove the prior profile's module rules and
reject stale generation work; rollback restores both profile and module snapshot.
Discovery is automatic, activation remains explicit; imports and changed assets
are disabled/pending approval until validated and accepted. Preserve last-known
approved bytes rather than silently executing edited assets. No global module loading
in this phase; consider explicit global opt-in separately if requested.

Asset and lifecycle plan: local manifests plus profile-relative JS/data files first;
later portable profile/module bundles and HTTPS subscriptions. Remote script downloads
are a separate user-approved action with pinned digest. Import and update are
preview-only until explicitly approved. Validate complete manifests and assets,
review diff, commit atomically, retain last-known approved version and support rollback.
Asset hashes identify the exact reviewed bytes. No automatic execution after import.

Out of scope: foreign-format import, conversion and source-format matching for
.sgmodule, Loon or Quantumult X. NetVerge does not read, convert or match foreign
config formats, and treats no INI directive as configuration or a permission grant.
Native modules are the only accepted manifest format in this stage.

## Script syntax and execution contract

Keep Surge-style JavaScript runtime APIs, independently of the native module format.
Native scripts entries use type: http-request or http-response, typed match conditions,
script (relative to active configuration root), requires-body, max-size, timeout
(seconds), and argument.
First matching enabled script per phase, explicit ordering. Later consider generic/cron;
routing, event and system control APIs are outside this stage. For script API reference:
https://manual.nssurge.com/scripting/overview.html and https://manual.nssurge.com/scripting/api.html.

Minimum globals: read-only copies of $request and $response (phase-specific), $argument,
console.log, and $done(result). Support $done() as unchanged, header/body changes only
after validating output, same-authority URL changes only when explicitly allowed,
and later explicit local synthetic responses. Exactly one completion; reject unknown
result fields; bounded output. Never expose process, require, filesystem, raw sockets,
route lease credentials, worker credentials, CA private keys, or host application IPC.
No implicit $httpClient or persistent storage; future brokered permissions only.
Do not claim complete Surge compatibility: NetVerge admits traffic after Mihomo chooses
a route, so scripts cannot change the upstream authority or routing policy in-place.
Reject attempts to do so. Cross-host redirects, if added, must create a new client
request rather than reusing the original connection lease.

Use a separate constrained execution process, not Whistle main thread or Node vm as a
security boundary. Evaluate restricted JS runtimes with no native modules or network
bindings. Require OS-level resource and process-tree limits, wall-clock deadline,
concurrency quota, bounded IPC input/output, sanitized logs and cancellation. Suggested
initial ceilings: 1s execution deadline (configurable downward; hard upper cap 5s),
256 KiB body and output, 4 concurrent invocations, 64 MiB per runner; validate experimentally
before promising these limits. Body-free scripts should not buffer bodies. On failure,
discard all script mutations and pass the original admitted request/response unchanged
if no output has been committed. Never retry a partially transmitted request or silently
bypass the original MITM scope. Explicit blocking actions need separate validation.

## Delivery sequence and exit criteria

Work in small independently reviewed increments, reusing existing production code
and tests. Verify actual GitHub Actions results for the exact tested source revision
and artifact before claiming completion or starting the next increment. Documentation-only
commits do not invalidate source-code CI evidence; note the tested code SHA separately.
A failed or cancelled relevant run is not a pass. Fix/revalidate the current gate first.
Do not create unused alternative implementations, speculative adapters or duplicate helpers.

- 8.1: centralized matching plan, typed rule model, bounded matcher and migration.
8.2: isolate `local` and `remote` profiles into dedicated `profiles/<profile-uid>/config.yaml`
workspaces (`config::workspace`), automatically migrating flat legacy profile files after
persisting `profiles.yaml` while preserving UID, subscription metadata, proxy selection,
companion chains, backup/restore, generation-checked profile switching and rollback, and
config-root-relative asset boundary checks (rejecting traversal, symlinks and reparse points).
8.3: recursively discover `module.yaml` (`kind: netverge-module`, `schema: 1`) inside the
active profile workspace (`core::mitm::module_manifest` + `module_manager`), rejecting YAML
anchors/aliases/tags/merge keys/duplicate keys/unknown fields with line-numbered diagnostics,
verifying and hashing profile-root-relative script assets into `contentSha256`, storing
per-profile explicit approvals (`module-approvals/<uid>.json`) that preserve last-known
approved rules on unapproved edits, and compiling active module rewrites to
`compiled-module-rules.json` with local-wins precedence and atomic profile-switch sync.
- 8.4: approved modules support `action: { remove: [X-Custom-Debug] }` for
  request headers and the same action with `X-*` names for response headers.
  Each action names one to four headers, uses case-insensitive names, and applies
  in rule order. Local assignments retain precedence. Native module URL rules can
  use `action: { remove-query: [debug] }` to remove all occurrences of up to eight
  case-sensitive names. Names use unreserved ASCII and match percent-encoded forms.
  Surviving query pairs retain their original bytes and order. The first matching
  URL rule takes precedence. For response-body rules, optional match-whole: true
  requires search to equal the entire decoded text before the literal replacement.
  Whitespace is significant and the usual size limits and stream guards apply.
- 8.5: approved modules support terminal `mock` (inline UTF-8 `body` <= 16 KiB or `204`
  no-content) and `map-local` (`file` resolved relative to the active profile workspace root,
  <= 256 KiB, hashed into `contentSha256` and staged into content-addressed `approved-blobs`
  so unapproved asset edits preserve last-known approved bytes) with safe status codes,
  `content-type`, and `1..=4` `X-*` headers. First matching terminal local rule supersedes
  upstream URL/header/body forwarding without sending any application HTTP request upstream,
  while local editor `response-header` overrides retain precedence.
- 8.6a: optional one-shot response preview, default off. Capture only the next admitted response within 30 seconds; accept complete uncompressed UTF-8 JSON objects/arrays up to 2 KiB, observe final bytes after rewrite/local response without changing forwarding, redact known sensitive keys, warn that other sensitive content may remain. Clear cancels capture and discards previews. In-memory only, within the existing recent-request cap. Unit and packaged Windows UI/TLS acceptance required.
- 8.6b: export one selected inspector entry as sanitized HAR 1.2 metadata (copy or explicit save dialog) and a shell-quoted cURL template (Windows PowerShell or POSIX). Omit query, cookies, request and response bodies, previews and arbitrary header values; retain known MIME/length values only and label unknown timing phases and body size. Validate canonical original target and reject truncated/ambiguous paths. Warn that hostname/path may contain private identifiers. No network execution. Unit and packaged UI clipboard verification required.
- 8.6c: one explicitly confirmed GET/HEAD replay from a live inspector row, validated again by native IPC against the original id/time/method/URL. No original query, cookies, headers or body, no redirects/retries, one in flight, bounded timeout and response drain. Rule-mode TUN with enabled fake-IP DNS in 198.18.0.0/15 required; resolve using the system DNS path, pin the resolved fake IP and current verified worker CA, fail without direct/system-proxy fallback. No mixed-port proxy (the current core admits only TUN). Packaged Windows acceptance must demonstrate one original exit, no origin application HTTP request for Map Local, and explicit confirmation.
- 8.7a: standalone QuickJS/WASM runner in a disposable Node child process,
  with read-only snapshots, synchronous exactly-once $done(), bounded body-only
  output, guest memory/deadline and parent concurrency limits. Windows standalone
  runner tests passed at d4150d3 and merged a31599b; no live HTTP or packaged runner.
- 8.7b: pin reviewed script metadata and exact UTF-8 source bytes (1..=64 KiB)
  using the existing per-profile approval store and content-addressed approved blobs.
  Preserve approved bytes on edits/disable; legacy approvals without pins require
  fresh review. Keep script pins out of the compiled rewrite-worker snapshot.
  Module approval/pinning is not permission to execute. Windows Rust and packaged
  regression tests required; OS-level runner resource/process-tree containment,
  separate execution consent, and verified live HTTP integration remain later gates.
- 8.7c1: require the Windows Job Object launcher for every Windows standalone
  runner invocation; no fallback to an unconstrained child. The launcher joins
  an unnamed non-inheritable kill-on-close job before spawning Node, limits the
  entire job to two processes (launcher plus one runner) and 256 MiB committed
  memory, and enforces a wall-clock deadline including startup. Verify real
  Windows descendant denial, memory cap, timeout, and child cleanup when the
  launcher is killed. This is resource containment, not a Windows identity or
  filesystem/network sandbox, and does not grant consent or package/enable HTTP
  execution. Non-Windows development tests are not an OS isolation claim.
- 8.7c2: session-only per-workspace script consent, distinct from module approval.
  Review script source path/digest, phase, match conditions and body access in
  the desktop confirmation dialog. Grant only when the current module is
  approved/enabled, every script's exact host is admitted, and each pinned
  source has the expected length, UTF-8 encoding and digest. Bind consent to
  workspace generation, profile UID, module ID and full approved content digest;
  drop grants on profile switch/restart, approval/disable, revocation or an
  observed change/invalid asset/host scope. No grant is written to disk or to
  the rewrite-worker bundle. A later dispatcher must recheck this gate at
  invocation and mutation commit, handle in-flight cancellation, and package
  the contained runner; no real HTTP script execution in this increment.
  Acceptance: automatic desktop scenarios must use the exact same-revision
  package from the current build. A previous revision is not valid evidence.
  Wait for the actual MITM page marker after navigation/restart. Test separate
  script consent through native UI (cancel, grant, revoke, source edit, restart)
  without introducing live execution.
- 8.7d1: package the isolated runner, its pinned direct QuickJS dependency,
  complete installed dependency tree, and Windows Job Object executable alongside
  the actual Windows client. Include every runner file in the test package
  SHA256 inventory, reject missing/extra/changed files, and exercise the extracted
  runner with the packaged Node using the existing full standalone test suite.
  The package manifest is an integrity inventory, not a signed trust root.
  No production traffic hooks yet. 8.7d2 must establish a session-authenticated
  execution broker (including source/consent rechecks at execution and commit)
  before buffering or mutating an admitted request body.
  Desktop acceptance DNS fixture must reserve a loopback port on both UDP and
  TCP until app startup; on failure capture DNS endpoint ownership and filtered
  Service/Sidecar core logs. Retain the existing DNS readiness budget and strict
  TLS/original-route assertions; do not retry the application request.
- 8.7d2a: native request execution gate, separate from UI and transport.
  Give each explicit grant a monotonically increasing session serial (revoking
  and reauthorizing identical bytes cannot revive an old result). Prepare a
  non-cloneable, non-serializable, short-lived native ticket only from current
  approval, consent, verified pinned UTF-8 source and admitted request scope.
  Bind it to the workspace generation and internal worker session identity.
  Consume the ticket at commit, recheck approval, source, consent serial and
  scope, and reject out-of-policy body output. Initial native gate accepts
  exact host/path/method only; regex is rejected until the existing bounded
  worker matcher is integrated. No traffic mutation, runner invocation or
  network endpoint yet. The subsequent transport must authenticate the worker,
  maintain bounded one-use ticket state, cancel in-flight work on disconnect
  and serialize the final commit against current route/workspace generations.
  Native Windows regression tests required before that connection is enabled.
- 8.7d2b: authenticated, bounded private child stdin/stdout RPC between the
  desktop and the route worker. A fresh per-spawn random session and monotonic
  message IDs isolate worker replacements; the real packaged desktop must
  complete the ping handshake before reporting worker readiness. Native
  prepare/accept/cancel dispatch reuses the existing request gate, holds at
  most one short-lived ticket per worker, checks health/core and workspace
  generation, and drops state on pipe close or worker stop. Frame cap 512 KiB,
  fixed failure results, no network listener or frontend IPC. No guest runner
  calls or request mutation yet; the next increment must connect only admitted
  requests, handle cancellation and serialize actual forwarding against consent
  changes. Unit and same-revision Windows packaged acceptance required.
- 8.7d3: first live request-body hook on the same admitted IncomingMessage,
  before existing header/path rules and after terminal local-response planning.
  Native broker chooses first approved and authorized matching body script in
  module/declaration order. Exact host/path/method only, POST/PUT/PATCH with
  fixed positive length at most 256 KiB, UTF-8 JSON/plain text, no compressed,
  chunked, signed or binary bodies. Peek and immediately restore original bytes
  before asynchronous execution; change only unread body and Content-Length
  after native accept. Only URL without query, method, content type/length,
  argument and admitted body enter the guest. Single worker invocation; busy,
  denied, invalid, timeout and disconnect preserve original when live.
  Native accept is the consent commit point; later revocation cannot recall
  already committed in-flight results. No new upstream request or routing
  change. Real Windows POST/TLS acceptance must verify original exit exactly
  once, byte length, non-match/bypass, binary and oversize fallback, no consent,
  revoke, source edit and timeout. Response/regex/other request types remain
  deferred.
  Acceptance correction: the previous Windows Cargo step ran two native
  commands in one PowerShell script, allowing a successful workspace test
  to mask a failed MITM unit test. Split native commands into independent
  steps (including frontend install/prebuild and typecheck/test). Reject
  unknown fields on the empty ping payload using a strict struct variant
  and test malformed wire messages independently of authorization state.
  Earlier green workflow status is not proof that the Rust suite passed;
  require actual test summaries and a same-revision packaged regression.
- 8.7e1: live response body scripts reuse the bounded existing response
  rewrite buffer and native script gate, with a distinct response prepare
  operation and phase-bound ticket. Only positive fixed-length uncompressed
  UTF-8 JSON/plain-text 2xx responses, excluding 204/205/206, HEAD,
  signed, partial, binary and streaming bodies. Script sees sanitized
  request URL without query/method and response status/type/length/body.
  One shared execution slot across request/response, original payload on
  denial/failure, no upstream replay. Script result precedes literal
  module/local body rewrites; terminal local responses bypass script.
  Existing synchronous body rewrite path is retained. Test live Windows
  response mutation, consent, expiry, binary/gzip/oversize, original exit,
  Content-Length and ETag, with no response header/status writes.
- 8.7e2: reuse the existing bounded response decoder for single-layer gzip
  (including x-gzip), zlib/raw deflate, Brotli and Zstd when available in
  the bundled Node runtime. Enforce the 256 KiB wire and decoded limits,
  then the approved module's decoded max-size. Only the decoded UTF-8
  text and normalized length enter the guest; unchanged, denied, failed,
  invalid or unsupported responses retain their original encoded bytes
  and headers (unless an existing literal rule independently modifies
  them). Successful changes use the existing identity output path and
  clear stale encoding/length/ETag. Skip scripts for clients explicitly
  refusing identity. Fixed-length 2xx scope, MIME and signature/stream
  exclusions remain unchanged. Unit tests and packaged Windows TLS
  probes verify each supported encoding, original-wire fallback,
  malformed data and decompression limits.
  Acceptance correction: fix the truncated dynamic Content-Length regex
  in the native TLS fixture using a static header parser and exact decimal
  comparison. Both automatic core and manual desktop acceptance now check
  syntax of tracked engine/fixture CJS before expensive compilation or package
  download. A syntax failure must fail the job, not be ignored. All existing
  encoded-byte, header, original-route and TLS assertions remain required.
- 8.7f1: native grant-bound candidate selection for script URL regex.
  Reuse the existing bounded Whistle NFA and native manifest validator.
  Native filters exact host/path/method, phase, body length and consent,
  retaining at most 128 pinned candidates in declaration order. Only regex
  patterns (or null for an unconditional fallback) cross the pipe before
  selection, not source. Trusted worker matches the captured original URL
  including raw query, then selects one index on a one-use native ticket.
  Native rechecks pin, grant serial, workspace and worker generation before
  releasing source and again before accepting the result. No regex or query
  is passed into guest metadata. Exact-only first match retains the existing
  single prepare round trip. Tests cover order, no-match cancel, revoke/regrant,
  query-specific request/response matching and original-route invariants.
- 8.7f2a: add the safe Surge-style metadata surface: immutable
  $script.name (approved module ID:script ID), type, startTime (epoch
  seconds), sessionID (fresh random UUID), binaryBodyMode=false;
  $request.id (opaque UUID shared by both phases of the same admitted
  IncomingMessage via WeakMap); and $environment.system (actual OS only).
  No Surge version/build spoofing, device ID, $network, secrets or new host
  bindings. Preserve existing argument/no-op/body-only behavior and the
  query/header redaction boundary. Runner validates metadata and creates
  invocation-local session IDs inside the contained process. Tests cover
  immutable metadata, malformed input, repeated invocations, native pinned
  name and a paired real Windows request/response that checks shared request
  ID and distinct session IDs without persistent state. Header/URL/status
  writes, networking, storage and binary APIs remain separate gated work.
- 8.7f2b: bounded $done({headers}) output patch for the existing admitted
  body-script paths, not unrestricted replacement of HTTP headers. Request
  and response may set/replace up to four X-Custom-* names, 1024 printable
  ASCII bytes each; reject reserved/sensitive-looking names, duplicate
  case-insensitive names, Connection-nominated fields, getters and malformed
  completion. No header removal or arbitrary header reads. Validate in the
  contained runner, trusted worker and native accept boundary (reuse native
  declarative header validator). Body and header outputs share one consent
  ticket; invalid output rejects both. Header-only response changes preserve
  exact compressed bytes, Content-Length and ETag. Request declarative
  rules still run after scripts; response header scripts patch the held
  headers after declarative header rules. Existing scoped body limits,
  first-match policy and original route remain unchanged. Unit tests cover
  patch-only, combined outputs and denial; real Windows probes verify
  request header at origin and response header at client, including
  unchanged fallback and compressed response cases.
- 8.7f2c1: metadata-only request scripts on GET/HEAD/OPTIONS/DELETE
  with absent or single zero Content-Length and no transfer encoding,
  signature, trailer, expectation or upgrade. No body peek or consumption.
  Native candidates select requires-body=false with bodyLen=null; runner
  receives no body field or original headers, and native/worker/runner
  reject any body output. Reuse the existing custom header patch, original
  URL regex, session grant and commit boundary; first match remains per
  eligible lane. Signed, nonempty or ambiguous requests bypass this lane.
  Tests cover all four methods, no body read, wrong scope, illegal body
  output, denial, timeout, revocation, query mismatch, bypass and one
  original TLS exit. Response metadata-only execution (including HEAD,
  204 and streaming) remains separate work.
- 8.7f2c2: metadata-only response scripts on HEAD (2xx except 206),
  204/205/304. Reuse the held response header/end path, without decoding
  or presenting payload to the guest. Reject transfer encoding, trailers,
  signatures, partial responses and unexpected body writes; a two-second
  hold limit before end falls back to original streaming behavior. Native
  accepts bodyLen=null only on this status/method lane, and runner/worker/
  native reject all body output. Header patches preserve status, original
  representation length, ETag and other unrelated fields. Terminal local
  responses remain outside script execution. Test status scope, forbidden
  body output, grant and revoke, signed response bypass, unchanged fallback,
  and real Windows TLS HEAD/204/205/304 including original exit.
  General streaming responses remain deferred; no asynchronous write queue.
  Acceptance fixture correction: the expanded script manifest exceeded the
  existing 2048-byte YAML line limit when serialized as compact JSON.
  Use one atomic formatted fixture writer for all module revisions and
  assert both line and total size limits before writing; do not relax the
  production parser or skip any script acceptance assertions.
- 8.8: native module subscriptions, reviewed updates and rollback only.
  Foreign-format import and conversion, including Surge .sgmodule format
  matching and INI compatibility, is out of scope for 8.8. Re-open it only as
  a separate decision after native module semantics are stable.
  - 8.8a (Windows development build): Profile Modules → Preview subscription fetches
    one explicitly entered public HTTPS native manifest (direct connection, no
    redirects, 15 s total, 64 KiB). It compares rule and script definitions with the
    active profile's stored approval, not an unapproved edit on disk. The manifest
    hash covers only the fetched bytes; the approved module digest covers its reviewed
    assets too. Map Local files and script sources are listed but not fetched or
    executed. Preview, refresh, failure and dismissal do not install files or change
    approvals, active rules, proposed hostnames or script consent.
  - Applying a reviewed remote revision and retaining it for rollback are not part of
    the read-only preview. Foreign-format import is excluded from 8.8 entirely.
- 8.9: Windows real TUN/TLS, route identity, existing service/Sidecar lifecycle,
  packaging/rollback, stress and safety tests. macOS follows as Stage 9.

Maintain existing development-only gate and Windows-first testing. No production release
or broad third-party script execution until these gates pass. 8.1a only changes match
planning; module parser, script runner, UI changes and new rule syntax remain planned.
