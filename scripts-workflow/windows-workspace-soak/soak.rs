
#[cfg(all(windows, feature = "netverge-windows-test"))]
#[test]
fn workspace_storage_soak() -> Result<()> {
    use crate::config::{IProfiles, PrfItem, workspace};
    use crate::core::owner_identity::{ensure_private_ca_directory, verify_private_ca_storage};
    use std::fs;
    use std::time::{Duration, Instant};

    ensure!(!module_management_available(), "requires an isolated runner without route bootstrap");
    let (root, state, ws_a) = revert_fixture("soak")?;
    let profiles = root.join("profiles");
    let ws_b = profiles.join("prof-b");
    fs::create_dir(&ws_b)?;
    fs::write(ws_a.join("config.yaml"), b"# A\n")?;
    fs::write(ws_b.join("config.yaml"), b"# B\n")?;
    let mut selected = IProfiles {
        current: None,
        items: Some(
            ["prof-a", "prof-b"]
                .into_iter()
                .map(|uid| PrfItem {
                    uid: Some(uid.into()),
                    itype: Some("local".into()),
                    file: Some(format!("{uid}/config.yaml").into()),
                    ..PrfItem::default()
                })
                .collect(),
        ),
    };
    let first = preview_modules_in_dirs(&state, Some("prof-a"), Some(&ws_a), &[])?.modules[0]
        .content_sha256
        .clone();
    set_module_approval_in_dirs(&state, "prof-a", &ws_a, "com.example.debug", &first, true, &[])?;
    let store_a = approval_file(&state, "prof-a")?;
    let store_b = approval_file(&state, "prof-b")?;
    let baseline = fs::read(&store_a)?;
    let compiled = state.join(COMPILED_MODULE_FILE);
    let private = root.join("acl-fixture");
    ensure_private_ca_directory(&private)?;
    let marker = private.join("root.key");
    fs::write(&marker, b"inert marker, not a key")?;
    let blocked = state.join("occupied-directory");
    fs::create_dir(&blocked)?;

    let start = Instant::now();
    let mut switches = 0_u64;
    let mut refusals = 0_u64;
    let mut next_sample = 60;
    while start.elapsed() < Duration::from_secs(600) || switches < 2_000 {
        ensure!(start.elapsed().as_secs() < 720, "soak too slow: {switches} switches");
        let a = switches % 2 == 0;
        let (uid, ws) = if a { ("prof-a", &ws_a) } else { ("prof-b", &ws_b) };
        selected.current = Some(uid.into());
        let prior = active_workspace_snapshot();
        let stale = workspace::begin_workspace_switch();
        let generation = workspace::begin_workspace_switch();
        let stale_result = workspace::sync_active_workspace(Some(stale), &selected, &profiles);
        assert!(matches!(stale_result, Err(e) if e.to_string() == "stale profile workspace switch generation"));
        assert_eq!(prior, active_workspace_snapshot());
        let current = workspace::sync_active_workspace(Some(generation), &selected, &profiles)?;
        assert_eq!(current.generation, generation);
        assert_eq!(current.uid.as_deref(), Some(uid));
        assert_eq!(current.root.as_ref(), Some(ws));
        assert_eq!(current, active_workspace_snapshot());
        assert_eq!(
            workspace::inspect_active_profile_storage(&selected, Some(&profiles)),
            workspace::ActiveProfileStorage::WorkspaceFile
        );

        // Exercise publication in the synthetic workspace, never the live route runtime.
        write_compiled_snapshot_in_dirs(&state, current.uid.as_deref(), current.root.as_deref())?;
        if a {
            let snapshot: CompiledModuleRuleBundle = serde_json::from_slice(&fs::read(&compiled)?)?;
            assert_eq!(snapshot.profile_uid, uid);
            assert_eq!(snapshot.local.len(), 1);
        } else {
            assert!(!compiled.try_exists()?);
        }
        let store = if a { &store_a } else { &store_b };
        let error = publication::commit_approval(store, b"pending", || {
            assert_eq!(fs::read(store)?, b"pending");
            anyhow::bail!("synthetic publication failed")
        });
        assert!(matches!(error, Err(e) if e.root_cause().to_string() == "synthetic publication failed"));
        assert_eq!(fs::read(&store_a)?, baseline);
        assert!(!store_b.try_exists()?);
        assert!(write_atomic_private(&blocked, b"not committed").is_err());
        assert!(blocked.is_dir());
        for dir in [&state, &state.join("module-approvals")] {
            for entry in fs::read_dir(dir)? {
                assert!(!entry?.file_name().to_string_lossy().starts_with(".nvmod-"));
            }
        }
        if switches % 32 == 0 {
            let alias = private.join("extra-link");
            fs::hard_link(&marker, &alias)?;
            let check = verify_private_ca_storage(&private, true);
            assert!(matches!(check, Err(e) if e.to_string().contains("single-link")));
            fs::remove_file(alias)?;
            refusals += 1;
        }
        verify_private_ca_storage(&private, true)?;
        switches += 1;
        if start.elapsed().as_secs() >= next_sample {
            println!("HEALTH: elapsed_s={} switches={switches} ACL_refusals={refusals}", start.elapsed().as_secs());
            next_sample += 60;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    selected.current = None;
    let last = workspace::sync_active_workspace(Some(workspace::begin_workspace_switch()), &selected, &profiles)?;
    assert!(last.uid.is_none() && last.root.is_none());
    write_compiled_snapshot_in_dirs(&state, None, None)?;
    assert!(!compiled.try_exists()?);
    assert_eq!(fs::read(ws_a.join("config.yaml"))?, b"# A\n");
    assert_eq!(fs::read(ws_b.join("config.yaml"))?, b"# B\n");
    assert_eq!(fs::read(marker)?, b"inert marker, not a key");
    assert!(!module_management_available());
    fs::remove_dir_all(&root)?;
    assert!(!root.try_exists()?);
    println!("PASS: elapsed_s={} switches={switches} stale_rejections={switches} rollbacks={switches} failed_renames={switches} ACL_rechecks={switches} invalid_link_refusals={refusals}; no staged files or fixture left", start.elapsed().as_secs());
    Ok(())
}
