use super::{SubscriptionChangeKind, review_in_dir};
use crate::core::mitm::{
    module_manager::{SNAPSHOT_REVISION, preview_modules_in_dirs, set_module_approval_in_dirs},
    module_manifest::sha256_hex,
};
use anyhow::{Context as _, Result};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

const BASE: &str = r"kind: netverge-module
schema: 1
id: com.example.preview
name: Preview
version: '1'
rewrite:
  - id: h
    type: response-header
    match: {host: api.example.test, path: /demo}
    action: {set: {X-Review: approved}}
  - id: data
    type: map-local
    match: {host: api.example.test, path: /item}
    action: {file: assets/old.json}
scripts:
  - id: s
    type: http-response
    match: {host: api.example.test, path: /demo}
    script: scripts/old.js
";

fn snapshot(dir: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files.insert(path.clone(), Vec::new());
            files.extend(snapshot(&path)?);
        } else {
            files.insert(path.clone(), fs::read(path)?);
        }
    }
    Ok(files)
}

#[test]
fn preview_reads_only_the_selected_approval_and_never_materializes_references() -> Result<()> {
    let serial = SNAPSHOT_REVISION.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("nv-subscription-review-{}-{serial}", std::process::id()));
    let result = (|| -> Result<()> {
        let dir = root.join("mitm");
        let workspace = root.join("profile-a");
        fs::create_dir_all(workspace.join("assets"))?;
        fs::create_dir_all(workspace.join("scripts"))?;
        fs::write(workspace.join("module.yaml"), BASE)?;
        fs::write(workspace.join("assets/old.json"), b"v1")?;
        fs::write(workspace.join("scripts/old.js"), b"// reviewed fixture")?;
        let initial = preview_modules_in_dirs(&dir, Some("profile-a"), Some(&workspace), &[])?;
        let module = initial.modules.first().context("expected local module")?;
        set_module_approval_in_dirs(
            &dir,
            "profile-a",
            &workspace,
            &module.id,
            &module.content_sha256,
            true,
            &[],
        )?;
        // The live file differs from the approved baseline. The incoming asset
        // paths intentionally exist neither on disk nor on a network fixture.
        fs::write(workspace.join("module.yaml"), BASE.replace("approved", "edited"))?;
        let before = snapshot(&root)?;
        let candidate = BASE
            .replace("version: '1'", "version: '2'")
            .replace("approved", "edited")
            .replace("old.json", "candidate.json")
            .replace("old.js", "candidate.js");
        let preview = review_in_dir(&dir, "profile-a", &candidate)?;
        assert_eq!(preview.approved_sha256.as_deref(), Some(module.content_sha256.as_str()));
        assert_eq!(preview.manifest_sha256, sha256_hex(candidate.as_bytes()));
        assert_eq!(preview.version, "2");
        let head = preview
            .changes
            .iter()
            .find(|c| c.entry == "response-header/h")
            .context("missing rule diff")?;
        assert_eq!(head.status, SubscriptionChangeKind::Changed);
        let value = head
            .fields
            .iter()
            .find(|f| f.name == "value")
            .context("missing header delta")?;
        assert_eq!(
            value.approved,
            Some(format!("8 bytes · SHA256 {}", sha256_hex(b"approved")))
        );
        assert_eq!(
            value.candidate,
            Some(format!("6 bytes · SHA256 {}", sha256_hex(b"edited")))
        );
        let script = preview
            .changes
            .iter()
            .find(|c| c.entry == "script/s")
            .context("missing script diff")?;
        assert!(
            script
                .fields
                .iter()
                .any(|f| f.name == "script" && f.candidate.as_deref() == Some("scripts/candidate.js"))
        );
        assert!(!preview.changes.iter().any(|c| c.entry == "local-response/data"));
        assert_eq!(preview.unverified_assets.len(), 2);
        for (path, expected) in [
            ("scripts/candidate.js", sha256_hex(b"// reviewed fixture")),
            ("assets/candidate.json", sha256_hex(b"v1")),
        ] {
            let asset = preview
                .unverified_assets
                .iter()
                .find(|a| a.path == path)
                .context("missing unverified asset")?;
            assert_eq!(asset.approved_sha256.as_deref(), Some(expected.as_str()));
        }
        let foreign = review_in_dir(&dir, "profile-b", &candidate)?;
        assert!(foreign.approved_sha256.is_none());
        assert!(
            foreign
                .changes
                .iter()
                .all(|c| c.status == SubscriptionChangeKind::Added)
        );
        let empty = "kind: netverge-module\nschema: 1\nid: com.example.preview\nname: Empty\nversion: '3'\n";
        let removed = review_in_dir(&dir, "profile-a", empty)?;
        assert_eq!(removed.changes.len(), 3);
        assert!(
            removed
                .changes
                .iter()
                .all(|c| c.status == SubscriptionChangeKind::Removed)
        );
        for invalid in ["../outside.js", "/outside.js", "C:/outside.js"] {
            assert!(review_in_dir(&dir, "profile-a", &candidate.replace("scripts/candidate.js", invalid)).is_err());
        }
        assert!(review_in_dir(&dir, "profile-a", "kind: unsupported").is_err());
        assert_eq!(snapshot(&root)?, before);
        Ok(())
    })();
    let _ = fs::remove_dir_all(root);
    result
}

#[test]
fn preview_diff_sorts_overlapping_entries_and_fields_without_repeating_them() {
    use super::{Entries, Fields, diff};
    use serde_json::Value;

    let before = Entries::from([
        ("b".into(), Fields::from([("q".into(), Value::from(1))])),
        ("c".into(), Fields::new()),
    ]);
    let after = Entries::from([
        ("a".into(), Fields::new()),
        (
            "b".into(),
            Fields::from([("p".into(), Value::from(0)), ("q".into(), Value::from(2))]),
        ),
    ]);
    let changes = diff(&before, &after);
    assert!(changes.iter().map(|change| change.entry.as_str()).eq(["a", "b", "c"]));
    assert!(changes[1].fields.iter().map(|field| field.name.as_str()).eq(["p", "q"]));
}
