//! Session-only execution consent and native request-script execution gate.
//! No HTTP endpoint or traffic hook is exposed in this increment. A future
//! dispatcher must authenticate its worker and hold the existing authorization
//! lock while preparing and accepting a result.
use super::{
    APPROVED_BLOBS_DIR, ModuleApprovalState, PinnedScript, ProfileModulesView, WorkspaceSnapshot,
    ensure_not_symlink_or_reparse, preview_modules_in_dirs, read_approval_store, sha256_hex, valid_hex_sha256,
};
use anyhow::{Context as _, Result, ensure};
use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, Instant},
};

#[derive(PartialEq, Eq)]
struct Grant {
    digest: String,
    serial: u64,
}

pub(super) struct ScriptAuthorizations {
    workspace: Option<WorkspaceSnapshot>,
    digests: BTreeMap<String, Grant>,
    next_serial: u64,
}

impl ScriptAuthorizations {
    pub(super) const fn new() -> Self {
        Self {
            workspace: None,
            digests: BTreeMap::new(),
            next_serial: 0,
        }
    }

    pub(super) fn select(&mut self, snapshot: &WorkspaceSnapshot) {
        if self.workspace.as_ref() != Some(snapshot) {
            self.digests.clear();
            self.workspace = Some(snapshot.clone());
        }
    }

    pub(super) fn revoke(&mut self, module_id: &str) {
        self.digests.remove(module_id);
    }

    pub(super) fn apply(&mut self, snapshot: &WorkspaceSnapshot, view: &mut ProfileModulesView) {
        self.select(snapshot);
        self.digests.retain(|id, grant| {
            view.profile_uid == snapshot.uid
                && view.modules.iter().any(|module| {
                    module.id == *id
                        && module.state == ModuleApprovalState::Active
                        && module.script_authorization_ready
                        && module.content_sha256 == grant.digest
                })
        });
        for module in &mut view.modules {
            module.script_authorized = self
                .digests
                .get(&module.id)
                .is_some_and(|grant| grant.digest == module.content_sha256);
        }
    }

    pub(super) fn authorize(
        &mut self,
        snapshot: &WorkspaceSnapshot,
        view: &ProfileModulesView,
        module_id: &str,
        expected_sha256: &str,
    ) -> Result<()> {
        self.select(snapshot);
        ensure!(
            snapshot.root.is_some() && snapshot.uid.is_some(),
            "active profile has no dedicated workspace"
        );
        ensure!(
            view.profile_uid == snapshot.uid,
            "active profile changed; reload modules"
        );
        let module = view
            .modules
            .iter()
            .find(|module| module.id == module_id)
            .context("module is unavailable or failed validation")?;
        ensure!(
            module.state == ModuleApprovalState::Active && module.script_authorization_ready,
            "approve the current module, verify script assets and enable its MITM hostnames first"
        );
        ensure!(
            valid_hex_sha256(expected_sha256)
                && module.content_sha256 == expected_sha256
                && module.approved_sha256.as_deref() == Some(expected_sha256),
            "module files changed since review; refresh before authorizing"
        );
        // New consent, even for identical bytes, must not resurrect old
        // in-flight results after a revoke/re-authorize sequence.
        self.next_serial = self
            .next_serial
            .checked_add(1)
            .context("script grant serial exhausted")?;
        self.digests.insert(
            module_id.to_owned(),
            Grant {
                digest: expected_sha256.to_owned(),
                serial: self.next_serial,
            },
        );
        Ok(())
    }
}

pub(super) fn script_pins_valid(mitm_dir: &Path, pins: &[PinnedScript]) -> bool {
    let dir = mitm_dir.join(APPROVED_BLOBS_DIR);
    if ensure_not_symlink_or_reparse(mitm_dir).is_err() || ensure_not_symlink_or_reparse(&dir).is_err() {
        return false;
    }
    pins.iter().all(|pin| read_pinned_source(mitm_dir, pin).is_ok())
}

fn read_pinned_source(mitm_dir: &Path, pin: &PinnedScript) -> Result<String> {
    ensure!(
        valid_hex_sha256(&pin.source_sha256) && (1..=65_536).contains(&pin.source_len),
        "invalid pinned script metadata"
    );
    let dir = mitm_dir.join(APPROVED_BLOBS_DIR);
    let path = dir.join(&pin.source_sha256);
    ensure_not_symlink_or_reparse(mitm_dir)?;
    ensure_not_symlink_or_reparse(&dir)?;
    ensure_not_symlink_or_reparse(&path)?;
    let bytes = super::super::settings::read_bounded(&path)?;
    ensure!(
        bytes.len() == pin.source_len as usize && sha256_hex(&bytes) == pin.source_sha256,
        "pinned script integrity check failed"
    );
    Ok(String::from_utf8(bytes)?)
}

// The following native boundary is intentionally not registered as IPC or
// network API. Only the future authenticated, generation-bound worker broker
// may construct this context. It must use trusted admission data, not a
// script's or HTTP client's assertion of the worker identity or request scope.
#[allow(
    dead_code,
    reason = "8.7d2 native gate; authenticated transport follows after Windows acceptance"
)]
pub(super) mod request_gate {
    use super::*;

    const MAX_LEASE: Duration = Duration::from_secs(10);

    pub(in crate::core::mitm::module_manager) struct Context<'a> {
        pub mitm_dir: &'a Path,
        pub workspace: &'a WorkspaceSnapshot,
        pub active_hosts: &'a [String],
        // Opaque, generation-specific internal worker identity; never a URL,
        // process ID alone, script-visible value or persisted credential.
        pub worker_session: &'a str,
    }

    #[derive(Clone, PartialEq, Eq, serde::Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    pub(in crate::core::mitm::module_manager) struct RequestScope {
        pub host: String,
        pub path: String,
        pub method: String,
        // Bytes that the broker actually admitted, not Content-Length alone.
        // None means no body is available to the guest.
        pub body_len: Option<usize>,
    }

    // No Clone/Serialize/Debug: native one-use capability, not a frontend
    // token, reusable JSON object or a source of sensitive log output.
    pub(in crate::core::mitm::module_manager) struct PreparedRequestScript {
        module_id: String,
        pin: PinnedScript,
        grant_serial: u64,
        digest: String,
        workspace: WorkspaceSnapshot,
        worker_session: String,
        scope: RequestScope,
        deadline: Instant,
        pub source: String,
    }

    impl PreparedRequestScript {
        pub fn timeout_ms(&self) -> u32 {
            u32::from(self.pin.entry.timeout.unwrap_or(1)) * 1000
        }
        pub fn argument(&self) -> Option<&str> {
            self.pin.entry.argument.as_deref()
        }
        pub fn max_body_bytes(&self) -> usize {
            self.pin.entry.max_size.unwrap_or(262_144) as usize
        }
        pub fn requires_body(&self) -> bool {
            self.pin.entry.requires_body
        }
        pub fn phase(&self) -> &str {
            &self.pin.entry.kind
        }
        pub fn script_name(&self) -> String {
            format!("{}:{}", self.module_id, self.pin.entry.id)
        }
    }

    fn checked_pin(
        grants: &mut ScriptAuthorizations,
        ctx: &Context<'_>,
        module_id: &str,
        script_id: &str,
    ) -> Result<(PinnedScript, String, u64, String)> {
        grants.select(ctx.workspace);
        let result = (|| -> Result<_> {
            ensure!(!ctx.worker_session.is_empty(), "missing script worker session");
            let uid = ctx.workspace.uid.as_deref().context("no active script profile")?;
            let root = ctx.workspace.root.as_deref().context("no active script workspace")?;
            // Fresh discovery rechecks workspace source, metadata and all
            // pinned blobs against the current approval and admitted hosts.
            let mut view = preview_modules_in_dirs(ctx.mitm_dir, Some(uid), Some(root), ctx.active_hosts)?;
            grants.apply(ctx.workspace, &mut view);
            let grant = grants
                .digests
                .get(module_id)
                .context("script execution not authorized")?;
            let store = read_approval_store(ctx.mitm_dir, uid)?;
            let entry = store
                .modules
                .get(module_id)
                .context("script module no longer approved")?;
            ensure!(
                entry.enabled && entry.approved_sha256 == grant.digest,
                "script approval changed"
            );
            let pin = entry
                .approved_scripts
                .iter()
                .find(|pin| pin.entry.id == script_id)
                .context("script not in approved module")?;
            // Recheck the pin against the freshly discovered metadata too,
            // including the exact source hash, rather than trusting a second
            // read of the approval file alone.
            let (live, _) = super::super::scan_live_modules(root)?;
            let current = live
                .iter()
                .find(|module| module.id == module_id)
                .context("script module no longer present")?;
            ensure!(
                current.content_sha256 == grant.digest && current.scripts == entry.approved_scripts,
                "script metadata changed during authorization"
            );
            let source = read_pinned_source(ctx.mitm_dir, pin)?;
            Ok((pin.clone(), grant.digest.clone(), grant.serial, source))
        })();
        if result.is_err() {
            // An observed invalid asset or failed authorization must not be
            // silently resurrected by restoring the previous source bytes.
            grants.revoke(module_id);
        }
        result
    }

    fn matches_scope(pin: &PinnedScript, scope: &RequestScope, phase: &str, worker_matched_regex: bool) -> bool {
        let cond = &pin.entry.condition;
        // Regex eligibility is attested only by the authenticated worker
        // selecting a pinned candidate with the existing bounded NFA.
        pin.entry.kind == phase
            && (cond.regex.is_none() || worker_matched_regex)
            && cond.host == scope.host
            && scope.path.starts_with('/')
            && !scope
                .path
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#'))
            && matches!(
                scope.method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            )
            && cond.path.as_ref().is_none_or(|path| path == &scope.path)
            && cond.method.as_ref().is_none_or(|method| method == &scope.method)
            && if pin.entry.requires_body {
                scope
                    .body_len
                    .is_some_and(|len| len <= pin.entry.max_size.unwrap_or(262_144) as usize)
            } else {
                scope.body_len.is_none()
            }
    }

    pub(in crate::core::mitm::module_manager) fn prepare(
        grants: &mut ScriptAuthorizations,
        ctx: &Context<'_>,
        module_id: &str,
        script_id: &str,
        scope: RequestScope,
    ) -> Result<PreparedRequestScript> {
        prepare_phase(grants, ctx, module_id, script_id, scope, "http-request", false)
    }

    fn prepare_phase(
        grants: &mut ScriptAuthorizations,
        ctx: &Context<'_>,
        module_id: &str,
        script_id: &str,
        scope: RequestScope,
        phase: &str,
        worker_matched_regex: bool,
    ) -> Result<PreparedRequestScript> {
        let (pin, digest, grant_serial, source) = checked_pin(grants, ctx, module_id, script_id)?;
        ensure!(
            matches_scope(&pin, &scope, phase, worker_matched_regex),
            "request outside approved script scope"
        );
        Ok(PreparedRequestScript {
            module_id: module_id.to_owned(),
            pin,
            grant_serial,
            digest,
            workspace: ctx.workspace.clone(),
            worker_session: ctx.worker_session.to_owned(),
            scope,
            deadline: Instant::now() + MAX_LEASE,
            source,
        })
    }

    // Select in existing module approval order and manifest declaration order.
    // With no session grants, avoid scanning the workspace for normal traffic.
    pub(in crate::core::mitm::module_manager) fn prepare_matching_body(
        grants: &mut ScriptAuthorizations,
        ctx: &Context<'_>,
        scope: RequestScope,
        phase: &str,
    ) -> Result<Option<PreparedRequestScript>> {
        ensure!(
            matches!(phase, "http-request" | "http-response"),
            "unsupported script phase"
        );
        grants.select(ctx.workspace);
        if grants.digests.is_empty() || scope.body_len.is_none() {
            return Ok(None);
        }
        let uid = ctx.workspace.uid.as_deref().context("no active script profile")?;
        let root = ctx.workspace.root.as_deref().context("no active script workspace")?;
        let mut view = preview_modules_in_dirs(ctx.mitm_dir, Some(uid), Some(root), ctx.active_hosts)?;
        grants.apply(ctx.workspace, &mut view);
        let store = read_approval_store(ctx.mitm_dir, uid)?;
        for module in view.modules.iter().filter(|m| m.script_authorized) {
            if let Some(entry) = store.modules.get(&module.id) {
                if let Some(pin) = entry
                    .approved_scripts
                    .iter()
                    .find(|pin| matches_scope(pin, &scope, phase, false))
                {
                    return prepare_phase(grants, ctx, &module.id, &pin.entry.id, scope, phase, false).map(Some);
                }
            }
        }
        Ok(None)
    }

    // Keep candidate identities, pins and consent serials in native memory.
    // Only patterns (not source or credentials) are sent for matching.
    pub(in crate::core::mitm::module_manager) struct Candidate {
        module_id: String,
        pin: PinnedScript,
        digest: String,
        serial: u64,
    }

    impl Candidate {
        pub fn regex(&self) -> Option<&str> {
            self.pin.entry.condition.regex.as_deref()
        }
    }

    pub(in crate::core::mitm::module_manager) fn candidates(
        grants: &mut ScriptAuthorizations,
        ctx: &Context<'_>,
        scope: &RequestScope,
        phase: &str,
    ) -> Result<Vec<Candidate>> {
        grants.select(ctx.workspace);
        if grants.digests.is_empty() {
            return Ok(Vec::new());
        }
        let uid = ctx.workspace.uid.as_deref().context("no active script profile")?;
        let root = ctx.workspace.root.as_deref().context("no active script workspace")?;
        let mut view = preview_modules_in_dirs(ctx.mitm_dir, Some(uid), Some(root), ctx.active_hosts)?;
        grants.apply(ctx.workspace, &mut view);
        let store = read_approval_store(ctx.mitm_dir, uid)?;
        let mut out = Vec::new();
        for module in view.modules.iter().filter(|m| m.script_authorized) {
            let Some(grant) = grants.digests.get(&module.id) else {
                continue;
            };
            let Some(entry) = store.modules.get(&module.id) else {
                continue;
            };
            ensure!(
                entry.enabled && entry.approved_sha256 == grant.digest,
                "script approval changed"
            );
            for pin in &entry.approved_scripts {
                if !matches_scope(pin, scope, phase, true) {
                    continue;
                }
                ensure!(out.len() < 128, "too many script candidates");
                out.push(Candidate {
                    module_id: module.id.clone(),
                    pin: pin.clone(),
                    digest: grant.digest.clone(),
                    serial: grant.serial,
                });
                // No later rule can win after an unconditional match.
                if pin.entry.condition.regex.is_none() {
                    return Ok(out);
                }
            }
        }
        Ok(out)
    }

    pub(in crate::core::mitm::module_manager) fn prepare_candidate(
        grants: &mut ScriptAuthorizations,
        ctx: &Context<'_>,
        scope: RequestScope,
        phase: &str,
        candidate: Candidate,
    ) -> Result<PreparedRequestScript> {
        let prepared = prepare_phase(
            grants,
            ctx,
            &candidate.module_id,
            &candidate.pin.entry.id,
            scope,
            phase,
            true,
        )?;
        ensure!(
            prepared.grant_serial == candidate.serial,
            "script consent changed since selection"
        );
        ensure!(
            prepared.pin == candidate.pin && prepared.digest == candidate.digest,
            "script candidate changed since selection"
        );
        Ok(prepared)
    }

    // Consume the ticket on success AND failure. No output becomes a request
    // mutation here; the future broker must apply it only on the admitted,
    // still-live request before releasing its serialized commit boundary.
    pub(in crate::core::mitm::module_manager) fn accept(
        grants: &mut ScriptAuthorizations,
        ctx: &Context<'_>,
        prepared: PreparedRequestScript,
        scope: &RequestScope,
        output_body: Option<String>,
    ) -> Result<Option<String>> {
        ensure!(
            prepared.workspace == *ctx.workspace
                && prepared.worker_session == ctx.worker_session
                && prepared.scope == *scope
                && Instant::now() < prepared.deadline,
            "stale script execution ticket"
        );
        let (pin, digest, serial, source) = checked_pin(grants, ctx, &prepared.module_id, &prepared.pin.entry.id)?;
        ensure!(
            serial == prepared.grant_serial
                && digest == prepared.digest
                && pin == prepared.pin
                && source == prepared.source
                && matches_scope(&pin, scope, &prepared.pin.entry.kind, true)
                && Instant::now() < prepared.deadline,
            "script consent or source changed during execution"
        );
        if let Some(body) = &output_body {
            ensure!(
                prepared.requires_body() && scope.body_len.is_some() && body.len() <= prepared.max_body_bytes(),
                "script result exceeds approved body access"
            );
        }
        Ok(output_body)
    }
}
