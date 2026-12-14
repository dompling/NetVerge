use super::script_authorization::request_gate::{self, Context as GateContext, RequestScope};
use super::*;

#[cfg(all(target_os = "macos", feature = "netverge-macos-module-test"))]
#[tokio::test]
async fn macos_test_build_manages_modules_without_authorizing_execution() -> Result<()> {
    assert!(module_management_available());
    assert!(!super::super::route_runtime::requested());
    assert!(module_hostnames().await?.is_empty());
    for authorized in [true, false] {
        let Err(error) = set_script_authorization(
            "prof-test".into(),
            "com.example.script".into(),
            "a".repeat(64),
            authorized,
        )
        .await
        else {
            anyhow::bail!("macOS unexpectedly accepted the script command");
        };
        assert_eq!(error.to_string(), "MITM module script execution is unavailable");
    }
    Ok(())
}

#[test]
fn discovers_validates_approves_preserves_on_edit_and_switches_profiles() -> Result<()> {
    let rev = SNAPSHOT_REVISION.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("nv-mod-mgr-{}-{rev}", std::process::id()));
    std::fs::create_dir_all(&root)?;
    let result = (|| -> Result<()> {
        let mitm_dir = root.join("mitm");
        let ws_a = root.join("profiles/prof-a");
        let ws_b = root.join("profiles/prof-b");
        std::fs::create_dir_all(ws_a.join("modules/debug"))?;
        std::fs::create_dir_all(ws_a.join("scripts"))?;
        std::fs::create_dir_all(ws_a.join("assets"))?;
        std::fs::create_dir_all(&ws_b)?;
        std::fs::write(ws_a.join("scripts/hook.js"), b"$done({});\n")?;
        std::fs::write(ws_a.join("assets/mock.json"), br#"{"version":1}"#)?;
        std::fs::write(
            ws_a.join("module.yaml"),
            "kind: netverge-module\nschema: 1\nid: com.example.escape\nname: Escape\nversion: '1.0'\nrewrite:\n  - id: bad\n    type: map-local\n    match:\n      host: api.example.test\n      path: /escape\n    action:\n      file: ../outside.json\n",
        )?;
        std::fs::write(
            ws_a.join("modules/debug/module.yaml"),
            "kind: netverge-module\nschema: 1\nid: com.example.debug\nname: Debug\nversion: '1.0'\nmitm:\n  hostnames:\n    - extra.example.test\nrewrite:\n  - id: h1\n    type: response-header\n    match:\n      host: api.example.test\n      path: /demo\n    action:\n      set:\n        X-Module: v1\n  - id: m1\n    type: map-local\n    match:\n      host: api.example.test\n      path: /mock\n    action:\n      file: assets/mock.json\nscripts:\n  - id: s1\n    type: http-response\n    match:\n      host: api.example.test\n    script: scripts/hook.js\n",
        )?;

        let preview = preview_modules_in_dirs(&mitm_dir, Some("prof-a"), Some(&ws_a), &[])?;
        assert_eq!(preview.diagnostics.len(), 1);
        assert_eq!(preview.modules.len(), 1);
        assert_eq!(preview.modules[0].id, "com.example.debug");
        assert_eq!(preview.modules[0].rewrite_count, 2);
        assert_eq!(preview.modules[0].state, ModuleApprovalState::Unapproved);
        assert!(
            !preview.modules[0].revert_available,
            "a first approval has nothing to restore"
        );
        assert_eq!(preview.modules[0].missing_mitm_hostnames, vec!["extra.example.test"]);
        assert!(!mitm_dir.join(COMPILED_MODULE_FILE).exists());

        assert!(
            set_module_approval_in_dirs(&mitm_dir, "prof-a", &ws_a, "com.example.debug", "stale", true, &[]).is_err()
        );
        let sha = preview.modules[0].content_sha256.clone();
        let active = set_module_approval_in_dirs(&mitm_dir, "prof-a", &ws_a, "com.example.debug", &sha, true, &[])?;
        assert_eq!(active.modules[0].state, ModuleApprovalState::Active);
        assert!(
            !active.modules[0].revert_available,
            "a first approval has nothing to restore"
        );
        let blob_v1 = sha256_hex(br#"{"version":1}"#);
        let approvals = mitm_dir.join("module-approvals");
        let saved = root.join("held-approvals");
        std::fs::rename(&approvals, &saved)?;
        prune_unreferenced_blobs(&mitm_dir);
        std::fs::rename(&saved, &approvals)?;
        assert_eq!(
            std::fs::read(mitm_dir.join(APPROVED_BLOBS_DIR).join(&blob_v1))
                .context("approved bytes lost while the approvals directory was unavailable")?,
            br#"{"version":1}"#
        );

        // Editing the referenced map-local asset marks UpdatePending while retaining approved v1 bytes.
        std::fs::write(ws_a.join("assets/mock.json"), br#"{"version":2}"#)?;
        let edited = preview_modules_in_dirs(&mitm_dir, Some("prof-a"), Some(&ws_a), &[])?;
        assert_eq!(edited.modules[0].state, ModuleApprovalState::UpdatePending);
        assert!(
            !edited.modules[0].revert_available,
            "an edit is not a retained revision"
        );
        write_compiled_snapshot_in_dirs(&mitm_dir, Some("prof-b"), Some(&ws_b))?;
        assert!(!mitm_dir.join(COMPILED_MODULE_FILE).exists());
        write_compiled_snapshot_in_dirs(&mitm_dir, Some("prof-a"), Some(&ws_a))?;
        let compiled_bytes = std::fs::read_to_string(mitm_dir.join(COMPILED_MODULE_FILE))?;
        assert!(compiled_bytes.contains(&blob_v1));
        assert_eq!(
            std::fs::read(mitm_dir.join(APPROVED_BLOBS_DIR).join(&blob_v1))?,
            br#"{"version":1}"#
        );

        // Re-approving commits v2 and keeps v1 bytes as the revert target.
        let sha_v2 = edited.modules[0].content_sha256.clone();
        let reapproved =
            set_module_approval_in_dirs(&mitm_dir, "prof-a", &ws_a, "com.example.debug", &sha_v2, true, &[])?;
        assert_eq!(reapproved.modules[0].state, ModuleApprovalState::Active);
        assert!(reapproved.modules[0].revert_available, "approving v2 retains v1");
        let blob_v2 = sha256_hex(br#"{"version":2}"#);
        assert_eq!(
            std::fs::read(mitm_dir.join(APPROVED_BLOBS_DIR).join(&blob_v1))
                .context("approval pruned the revision it can still revert to")?,
            br#"{"version":1}"#
        );
        assert_eq!(
            std::fs::read(mitm_dir.join(APPROVED_BLOBS_DIR).join(&blob_v2))?,
            br#"{"version":2}"#
        );

        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&root);
    result
}

/// Builds a profile whose only module serves `assets/mock.json` through a
/// map-local rule, so every approved revision has bytes on disk to restore.
fn revert_fixture(tag: &str) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let rev = SNAPSHOT_REVISION.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("nv-mod-revert-{tag}-{}-{rev}", std::process::id()));
    let mitm_dir = root.join("mitm");
    let ws = root.join("profiles/prof-a");
    std::fs::create_dir_all(ws.join("modules/debug"))?;
    std::fs::create_dir_all(ws.join("assets"))?;
    std::fs::write(ws.join("assets/mock.json"), br#"{"version":1}"#)?;
    std::fs::write(
        ws.join("modules/debug/module.yaml"),
        "kind: netverge-module\nschema: 1\nid: com.example.debug\nname: Debug\nversion: '1.0'\nrewrite:\n  - id: m1\n    type: map-local\n    match:\n      host: api.example.test\n      path: /mock\n    action:\n      file: assets/mock.json\n",
    )?;
    Ok((root, mitm_dir, ws))
}

#[test]
fn reverts_to_the_retained_revision_without_rereading_the_workspace() -> Result<()> {
    let (root, mitm_dir, ws) = revert_fixture("restore")?;
    let result = (|| -> Result<()> {
        let first = preview_modules_in_dirs(&mitm_dir, Some("prof-a"), Some(&ws), &[])?.modules[0]
            .content_sha256
            .clone();
        let approved = set_module_approval_in_dirs(&mitm_dir, "prof-a", &ws, "com.example.debug", &first, true, &[])?;
        assert!(
            !approved.modules[0].revert_available,
            "the first approval has no earlier revision"
        );

        std::fs::write(ws.join("assets/mock.json"), br#"{"version":2}"#)?;
        let second = preview_modules_in_dirs(&mitm_dir, Some("prof-a"), Some(&ws), &[])?.modules[0]
            .content_sha256
            .clone();
        let approved = set_module_approval_in_dirs(&mitm_dir, "prof-a", &ws, "com.example.debug", &second, true, &[])?;
        assert!(approved.modules[0].revert_available, "approving v2 retains v1");

        // Point the workspace at a third revision: neither stored revision can
        // be recovered from disk, so the restore has to come from the store.
        std::fs::write(ws.join("assets/mock.json"), br#"{"version":3}"#)?;
        if let Err(err) = revert_module_approval_in_dirs(&mitm_dir, "prof-a", &ws, "com.example.debug", "stale", &[]) {
            assert_eq!(
                err.to_string(),
                "module approval changed since it was shown; refresh before reverting"
            );
        } else {
            bail!("a stale expectation must be rejected");
        }

        let restored = revert_module_approval_in_dirs(&mitm_dir, "prof-a", &ws, "com.example.debug", &second, &[])?;
        assert_eq!(restored.modules[0].approved_sha256.as_deref(), Some(first.as_str()));
        assert!(restored.modules[0].revert_available, "a revert keeps its own undo");
        let v1 = mitm_dir.join(APPROVED_BLOBS_DIR).join(sha256_hex(br#"{"version":1}"#));
        assert_eq!(std::fs::read(&v1)?, br#"{"version":1}"#);
        let compiled = std::fs::read_to_string(mitm_dir.join(COMPILED_MODULE_FILE))?;
        assert!(compiled.contains(&sha256_hex(br#"{"version":1}"#)));
        assert!(!compiled.contains(&sha256_hex(br#"{"version":2}"#)));

        // Swapping back makes the rollback its own undo and keeps both revisions.
        let redone = revert_module_approval_in_dirs(&mitm_dir, "prof-a", &ws, "com.example.debug", &first, &[])?;
        assert_eq!(redone.modules[0].approved_sha256.as_deref(), Some(second.as_str()));
        for version in [1, 2] {
            let bytes = format!("{{\"version\":{version}}}");
            assert!(
                mitm_dir
                    .join(APPROVED_BLOBS_DIR)
                    .join(sha256_hex(bytes.as_bytes()))
                    .exists()
            );
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&root);
    result
}

#[test]
fn script_assets_are_pinned_and_legacy_approvals_require_review() -> Result<()> {
    let rev = SNAPSHOT_REVISION.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("nv-script-approval-{}-{rev}", std::process::id()));
    let result = (|| -> Result<()> {
        let mitm = root.join("mitm");
        let ws = root.join("profiles/prof-a");
        std::fs::create_dir_all(ws.join("scripts"))?;
        let source = ws.join("scripts/hook.js");
        let original = b"$done({});";
        let changed = b"$done({body: 'new'});";
        std::fs::write(&source, original)?;
        std::fs::write(
            ws.join("module.yaml"),
            r"
kind: netverge-module
schema: 1
id: com.example.scripts
name: Scripts
version: '1'
scripts:
  - id: response
    type: http-response
    match:
      host: api.example.test
      path: /demo
      method: GET
    script: scripts/hook.js
    requires-body: true
    max-size: 4096
    timeout: 2
    argument: example
",
        )?;
        let preview = || preview_modules_in_dirs(&mitm, Some("prof-a"), Some(&ws), &[]);
        let approve = |sha: &str, enabled| {
            set_module_approval_in_dirs(&mitm, "prof-a", &ws, "com.example.scripts", sha, enabled, &[])
        };
        let (first, digest, blob_path) = verify_legacy_pins(&mitm, original, preview, approve)?;

        let hosts = vec!["api.example.test".to_owned()];
        let review = || preview_modules_in_dirs(&mitm, Some("prof-a"), Some(&ws), &hosts);
        let snap = WorkspaceSnapshot {
            generation: 1,
            uid: Some("prof-a".into()),
            root: Some(ws.clone()),
        };
        let id = "com.example.scripts";
        let (mut grants, returned) = verify_consent_scope(&snap, &first, &digest, &preview()?, &mut review()?)?;

        // A corrupt content-addressed blob makes even an approved module
        // ineligible; restoring the bytes requires explicit new consent.
        std::fs::write(&blob_path, b"corrupt")?;
        let mut corrupt = review()?;
        assert!(!corrupt.modules[0].script_authorization_ready);
        grants.apply(&returned, &mut corrupt);
        assert!(!corrupt.modules[0].script_authorized);
        std::fs::write(&blob_path, original)?;
        let mut restored = review()?;
        grants.apply(&returned, &mut restored);
        assert!(!restored.modules[0].script_authorized);
        grants.authorize(&returned, &restored, id, &first.content_sha256)?;

        std::fs::write(&source, changed)?;
        let mut changed_view = review()?;
        grants.apply(&returned, &mut changed_view);
        assert!(!changed_view.modules[0].script_authorized);
        assert!(!changed_view.modules[0].script_authorization_ready);
        assert!(
            grants
                .authorize(&returned, &changed_view, id, &first.content_sha256)
                .is_err()
        );
        let pending = preview()?.modules.remove(0);
        assert_eq!(pending.state, ModuleApprovalState::UpdatePending);
        assert_ne!(pending.content_sha256, first.content_sha256);
        assert!(approve(&first.content_sha256, true).is_err());
        assert_eq!(std::fs::read(&blob_path)?, original);
        let disabled = approve(&pending.content_sha256, false)?;
        assert!(!disabled.modules[0].enabled);
        let store = read_approval_store(&mitm, "prof-a")?;
        assert_eq!(
            store.modules["com.example.scripts"].approved_sha256,
            first.content_sha256
        );
        assert_eq!(
            store.modules["com.example.scripts"].approved_scripts[0].source_sha256,
            digest
        );
        assert_eq!(std::fs::read(&blob_path)?, original);

        approve(&pending.content_sha256, true)?;
        // The superseded script bytes are retained as the revert target, so an
        // approval can no longer assume they were pruned.
        assert_eq!(std::fs::read(&blob_path)?, original);
        let next_blob = mitm.join(APPROVED_BLOBS_DIR).join(sha256_hex(changed));
        assert_eq!(std::fs::read(&next_blob)?, changed);
        let mut next = review()?;
        grants.apply(&returned, &mut next);
        assert!(next.modules[0].script_authorization_ready);
        assert!(!next.modules[0].script_authorized);
        assert!(!mitm.join(COMPILED_MODULE_FILE).exists());

        std::fs::write(&source, vec![b'x'; 65_537])?;
        let invalid = preview()?;
        assert!(invalid.modules.is_empty());
        assert_eq!(invalid.diagnostics.len(), 1);
        assert!(invalid.diagnostics[0].message.contains("65536"));
        assert_eq!(std::fs::read(next_blob)?, changed);
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&root);
    result
}

#[test]
fn native_request_gate_rechecks_pins_and_consumes_generation_bound_results() -> Result<()> {
    let rev = SNAPSHOT_REVISION.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("nv-request-gate-{}-{rev}", std::process::id()));
    let result = (|| -> Result<()> {
        let mitm = root.join("mitm");
        let ws = root.join("profiles/prof-a");
        std::fs::create_dir_all(ws.join("scripts"))?;
        let source = "$done({body: $request.body + '!'});";
        let file = ws.join("scripts/hook.js");
        std::fs::write(&file, source)?;
        std::fs::write(
            ws.join("module.yaml"),
            r"
kind: netverge-module
schema: 1
id: com.example.request
name: Request
version: '1'
scripts:
  - id: regex-body
    type: http-request
    match:
      host: api.example.test
      path: /demo
      method: POST
      regex: '^https://api\.example\.test/demo\?go=1$'
    script: scripts/hook.js
    requires-body: true
    max-size: 1024
  - id: request
    type: http-request
    match:
      host: api.example.test
      path: /demo
      method: POST
    script: scripts/hook.js
    requires-body: true
    max-size: 1024
    timeout: 2
    argument: test
  - id: metadata
    type: http-request
    match:
      host: api.example.test
      path: /demo
    script: scripts/hook.js
  - id: regex
    type: http-request
    match:
      host: api.example.test
      regex: '^https://api\.example\.test/demo$'
    script: scripts/hook.js
  - id: response-metadata
    type: http-response
    match:
      host: api.example.test
      path: /demo
    script: scripts/hook.js
",
        )?;
        let hosts = vec!["api.example.test".to_owned()];
        let snap = WorkspaceSnapshot {
            generation: 1,
            uid: Some("prof-a".into()),
            root: Some(ws.clone()),
        };
        let ctx = GateContext {
            mitm_dir: &mitm,
            workspace: &snap,
            active_hosts: &hosts,
            worker_session: "worker-a",
        };
        let id = "com.example.request";
        let review = || preview_modules_in_dirs(&mitm, Some("prof-a"), Some(&ws), &hosts);
        let digest = review()?.modules[0].content_sha256.clone();
        set_module_approval_in_dirs(&mitm, "prof-a", &ws, id, &digest, true, &hosts)?;
        let mut grants = ScriptAuthorizations::new();
        let scope = RequestScope {
            host: hosts[0].clone(),
            path: "/demo".into(),
            method: "POST".into(),
            body_len: Some(3),
        };
        let prepare =
            |grants: &mut ScriptAuthorizations| request_gate::prepare(grants, &ctx, id, "request", scope.clone());
        let authorize = |grants: &mut ScriptAuthorizations| grants.authorize(&snap, &review()?, id, &digest);
        assert!(prepare(&mut grants).is_err());
        authorize(&mut grants)?;
        verify_body_candidates(&mut grants, &ctx, &scope, id, source, authorize)?;

        // An identical revision with newly granted consent cannot revive a
        // result prepared before revocation (ABA).
        let ticket = prepare(&mut grants)?;
        grants.revoke(id);
        authorize(&mut grants)?;
        assert!(request_gate::accept(&mut grants, &ctx, ticket, &scope, Some("stale".into())).is_err());
        let ticket = prepare(&mut grants)?;
        let other = GateContext {
            worker_session: "worker-b",
            ..ctx
        };
        assert!(request_gate::accept(&mut grants, &other, ticket, &scope, None).is_err());
        let ticket = prepare(&mut grants)?;
        let switched = WorkspaceSnapshot {
            generation: 2,
            ..snap.clone()
        };
        let other = GateContext {
            workspace: &switched,
            ..ctx
        };
        grants.select(&switched);
        assert!(request_gate::accept(&mut grants, &other, ticket, &scope, None).is_err());
        assert!(prepare(&mut grants).is_err());
        authorize(&mut grants)?;

        for bad in [
            RequestScope {
                path: "/other".into(),
                ..scope.clone()
            },
            RequestScope {
                host: "bypass.example.test".into(),
                ..scope.clone()
            },
            RequestScope {
                method: "GET".into(),
                ..scope.clone()
            },
            RequestScope {
                body_len: Some(1025),
                ..scope.clone()
            },
            RequestScope {
                body_len: None,
                ..scope.clone()
            },
        ] {
            assert!(request_gate::prepare(&mut grants, &ctx, id, "request", bad).is_err());
        }
        let ticket = prepare(&mut grants)?;
        assert!(request_gate::accept(&mut grants, &ctx, ticket, &scope, Some("x".repeat(1025))).is_err());
        verify_metadata_candidates(&mut grants, &ctx, &scope, id)?;

        let ticket = prepare(&mut grants)?;
        std::fs::write(&file, "$done();")?;
        assert!(request_gate::accept(&mut grants, &ctx, ticket, &scope, None).is_err());
        std::fs::write(&file, source)?;
        assert!(prepare(&mut grants).is_err());
        authorize(&mut grants)?;
        let ticket = prepare(&mut grants)?;
        let blob = mitm.join(APPROVED_BLOBS_DIR).join(sha256_hex(source.as_bytes()));
        std::fs::write(&blob, "corrupt")?;
        assert!(request_gate::accept(&mut grants, &ctx, ticket, &scope, None).is_err());
        std::fs::write(&blob, source)?;
        assert!(prepare(&mut grants).is_err());
        authorize(&mut grants)?;
        let ticket = prepare(&mut grants)?;
        let no_hosts = GateContext {
            active_hosts: &[],
            ..ctx
        };
        assert!(request_gate::accept(&mut grants, &no_hosts, ticket, &scope, None).is_err());
        assert!(prepare(&mut grants).is_err());
        assert!(!mitm.join(COMPILED_MODULE_FILE).exists());
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&root);
    result
}

fn verify_legacy_pins(
    mitm: &Path,
    original: &[u8],
    preview: impl Fn() -> Result<ProfileModulesView>,
    approve: impl Fn(&str, bool) -> Result<ProfileModulesView>,
) -> Result<(DiscoveredModulePreview, String, PathBuf)> {
    let first = preview()?.modules.remove(0);
    assert_eq!(first.state, ModuleApprovalState::Unapproved);
    let digest = sha256_hex(original);
    let blob_path = mitm.join(APPROVED_BLOBS_DIR).join(&digest);
    assert!(!blob_path.exists());
    approve(&first.content_sha256, true)?;
    let stored = read_approval_store(mitm, "prof-a")?;
    let pins = &stored.modules["com.example.scripts"].approved_scripts;
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].source_sha256, digest);
    assert_eq!(pins[0].source_len as usize, original.len());
    assert_eq!(pins[0].entry.timeout, Some(2));
    assert_eq!(pins[0].entry.condition.method.as_deref(), Some("GET"));
    assert_eq!(std::fs::read(&blob_path)?, original);
    // No script instructions reach the current production rewrite worker.
    assert!(!mitm.join(COMPILED_MODULE_FILE).exists());

    // Simulate a store created before script pinning was implemented.
    let store_path = approval_file(mitm, "prof-a")?;
    let mut legacy = stored;
    legacy
        .modules
        .get_mut("com.example.scripts")
        .context("missing module")?
        .approved_scripts
        .clear();
    std::fs::write(&store_path, serde_json::to_vec(&legacy)?)?;
    assert_eq!(preview()?.modules[0].state, ModuleApprovalState::UpdatePending);
    approve(&first.content_sha256, true)?;
    assert_eq!(preview()?.modules[0].state, ModuleApprovalState::Active);
    Ok((first, digest, blob_path))
}

fn verify_consent_scope(
    snap: &WorkspaceSnapshot,
    first: &DiscoveredModulePreview,
    digest: &str,
    without_hosts: &ProfileModulesView,
    view: &mut ProfileModulesView,
) -> Result<(ScriptAuthorizations, WorkspaceSnapshot)> {
    let id = "com.example.scripts";
    let mut grants = ScriptAuthorizations::new();
    assert!(view.modules[0].script_authorization_ready);
    assert!(!view.modules[0].script_authorized);
    assert_eq!(view.modules[0].scripts[0].source_sha256, digest);
    assert!(grants.authorize(snap, view, id, "stale").is_err());
    assert!(
        grants
            .authorize(snap, without_hosts, id, &first.content_sha256)
            .is_err()
    );
    grants.authorize(snap, view, id, &first.content_sha256)?;
    grants.apply(snap, view);
    assert!(view.modules[0].script_authorized);
    let mut restarted = ScriptAuthorizations::new();
    restarted.apply(snap, view);
    assert!(!view.modules[0].script_authorized);

    // Revocation and a profile switch (including a return to the same
    // profile with a new generation) cannot resurrect the session grant.
    grants.revoke(id);
    grants.apply(snap, view);
    assert!(!view.modules[0].script_authorized);
    grants.authorize(snap, view, id, &first.content_sha256)?;
    grants.select(&WorkspaceSnapshot {
        generation: 2,
        uid: Some("prof-b".into()),
        root: None,
    });
    let returned = WorkspaceSnapshot {
        generation: 3,
        ..snap.clone()
    };
    grants.apply(&returned, view);
    assert!(!view.modules[0].script_authorized);
    grants.authorize(&returned, view, id, &first.content_sha256)?;
    Ok((grants, returned))
}

fn verify_body_candidates(
    grants: &mut ScriptAuthorizations,
    ctx: &GateContext<'_>,
    scope: &RequestScope,
    id: &str,
    source: &str,
    authorize: impl Fn(&mut ScriptAuthorizations) -> Result<()>,
) -> Result<()> {
    let candidates = request_gate::candidates(grants, ctx, scope, "http-request")?;
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].regex(), Some(r"^https://api\.example\.test/demo\?go=1$"));
    assert!(candidates[1].regex().is_none());
    let candidate = candidates.into_iter().next().context("regex candidate")?;
    let regex_ticket = request_gate::prepare_candidate(grants, ctx, scope.clone(), "http-request", candidate)?;
    assert_eq!(
        request_gate::accept(grants, ctx, regex_ticket, scope, Some("regex".into()))?,
        Some("regex".into())
    );
    let candidate = request_gate::candidates(grants, ctx, scope, "http-request")?
        .into_iter()
        .next()
        .context("regex candidate")?;
    grants.revoke(id);
    authorize(grants)?;
    assert!(request_gate::prepare_candidate(grants, ctx, scope.clone(), "http-request", candidate).is_err());
    let ticket = request_gate::prepare_matching_body(grants, ctx, scope.clone(), "http-request")?
        .context("expected approved matching body script")?;
    assert_eq!(ticket.source, source);
    assert_eq!(ticket.phase(), "http-request");
    assert_eq!(ticket.script_name(), "com.example.request:request");
    assert!(request_gate::prepare_matching_body(grants, ctx, scope.clone(), "http-response")?.is_none());
    assert_eq!(ticket.argument(), Some("test"));
    assert_eq!(ticket.timeout_ms(), 2000);
    assert_eq!(ticket.max_body_bytes(), 1024);
    assert_eq!(
        request_gate::accept(grants, ctx, ticket, scope, Some("abc!".into()))?,
        Some("abc!".into())
    );
    Ok(())
}

fn verify_metadata_candidates(
    grants: &mut ScriptAuthorizations,
    ctx: &GateContext<'_>,
    scope: &RequestScope,
    id: &str,
) -> Result<()> {
    // A body-less candidate is distinct from a body-authorized ticket.
    let get = RequestScope {
        method: "GET".into(),
        body_len: None,
        ..scope.clone()
    };
    let candidate = request_gate::candidates(grants, ctx, &get, "http-request")?
        .into_iter()
        .next()
        .context("expected metadata candidate")?;
    assert!(candidate.regex().is_none());
    let ticket = request_gate::prepare_candidate(grants, ctx, get.clone(), "http-request", candidate)?;
    assert!(!ticket.requires_body());
    assert_eq!(ticket.script_name(), "com.example.request:metadata");
    assert_eq!(request_gate::accept(grants, ctx, ticket, &get, None)?, None);
    let candidate = request_gate::candidates(grants, ctx, &get, "http-request")?
        .into_iter()
        .next()
        .context("expected metadata candidate")?;
    let ticket = request_gate::prepare_candidate(grants, ctx, get.clone(), "http-request", candidate)?;
    assert!(request_gate::accept(grants, ctx, ticket, &get, Some("forbidden".into())).is_err());
    let candidate = request_gate::candidates(grants, ctx, &get, "http-response")?
        .into_iter()
        .next()
        .context("expected response metadata candidate")?;
    let ticket = request_gate::prepare_candidate(grants, ctx, get.clone(), "http-response", candidate)?;
    assert!(!ticket.requires_body());
    assert_eq!(ticket.script_name(), "com.example.request:response-metadata");
    assert!(request_gate::accept(grants, ctx, ticket, &get, Some("forbidden".into())).is_err());
    let metadata = RequestScope {
        body_len: None,
        ..scope.clone()
    };
    let ticket = request_gate::prepare(grants, ctx, id, "metadata", metadata.clone())?;
    assert!(request_gate::accept(grants, ctx, ticket, &metadata, Some("forbidden".into())).is_err());
    assert!(request_gate::prepare(grants, ctx, id, "regex", metadata).is_err());
    Ok(())
}
