use super::IProfiles;
use crate::utils::help;
use anyhow::{Context as _, Result, ensure};
use serde_yaml_ng::Mapping;
use std::{
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

const MAX_UID_LEN: usize = 64;

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
        )
}

fn validate_profile_uid(uid: &str) -> Result<()> {
    ensure!(
        !uid.is_empty()
            && uid.len() <= MAX_UID_LEN
            && uid != "."
            && uid != ".."
            && !uid.ends_with(['.', ' '])
            && !is_windows_reserved_stem(uid)
            && uid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "invalid profile UID \"{uid}\""
    );
    Ok(())
}

fn ensure_not_symlink_or_reparse(path: &Path) -> Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("failed to inspect \"{}\"", path.display())),
    };
    ensure!(
        !meta.file_type().is_symlink(),
        "refusing symlink in profile workspace: \"{}\"",
        path.display()
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "refusing reparse point in profile workspace: \"{}\"",
            path.display()
        );
    }
    Ok(())
}

fn valid_single_filename(name: &str) -> bool {
    let mut components = Path::new(name).components();
    !name.is_empty()
        && !name.contains(['/', '\\', ':'])
        && !name.ends_with(['.', ' '])
        && !is_windows_reserved_stem(name)
        && matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(_)), None)
        )
}

fn validate_profile_rel_file(uid: &str, file: &str) -> Result<()> {
    if let Some(owner_uid) = file.strip_suffix("/config.yaml") {
        validate_profile_uid(owner_uid)?;
        ensure!(
            owner_uid == uid,
            "profile workspace file does not match the active profile"
        );
        return Ok(());
    }
    ensure!(
        valid_single_filename(file),
        "profile file must be a single filename or <uid>/config.yaml"
    );
    Ok(())
}

fn resolve_profile_file_in_dir(profiles_dir: &Path, uid: &str, file: &str) -> Result<PathBuf> {
    validate_profile_rel_file(uid, file)?;
    ensure_not_symlink_or_reparse(profiles_dir)?;
    if let Some(owner_uid) = file.strip_suffix("/config.yaml") {
        let ws_dir = profiles_dir.join(owner_uid);
        ensure_not_symlink_or_reparse(&ws_dir)?;
        let target = ws_dir.join("config.yaml");
        ensure_not_symlink_or_reparse(&target)?;
        return Ok(target);
    }
    let target = profiles_dir.join(file);
    ensure_not_symlink_or_reparse(&target)?;
    Ok(target)
}

/// Read the configured profile without migrating, creating, or removing workspace data.
pub(super) async fn read_profile_mapping(profiles_dir: &Path, uid: &str, file: &str) -> Result<Mapping> {
    let path = resolve_profile_file_in_dir(profiles_dir, uid, file)?;
    help::read_mapping(&path).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum ActiveProfileStorage {
    NoSelection,
    LegacyFile,
    WorkspaceFile,
    Unavailable,
}

pub(crate) fn inspect_active_profile_storage(
    profiles: &IProfiles,
    profiles_dir: Option<&Path>,
) -> ActiveProfileStorage {
    use ActiveProfileStorage::*;
    let Some(uid) = profiles.current.as_deref() else {
        return NoSelection;
    };
    let Some(file) = profiles.get_item(uid).ok().and_then(|item| item.file.as_deref()) else {
        return Unavailable;
    };
    let Some(dir) = profiles_dir else {
        return Unavailable;
    };
    let Ok(path) = resolve_profile_file_in_dir(dir, uid, file) else {
        return Unavailable;
    };
    if !path.is_file() {
        return Unavailable;
    }
    if file.ends_with("/config.yaml") {
        WorkspaceFile
    } else {
        LegacyFile
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
    const YAML: &str = "mode: rule\n";

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Result<Self> {
            let n = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!("netverge-workspace-read-{}-{n}", std::process::id()));
            fs::create_dir(&root)?;
            Ok(Self(root))
        }

        fn write(&self, file: &str) -> Result<()> {
            let path = self.0.join(file);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, YAML)?;
            Ok(())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn reads_legacy_profile_without_creating_workspace() -> Result<()> {
        let fixture = Fixture::new()?;
        fixture.write("legacy.yaml")?;
        let mapping = read_profile_mapping(&fixture.0, "Lactive", "legacy.yaml").await?;
        assert_eq!(mapping.get("mode").and_then(serde_yaml_ng::Value::as_str), Some("rule"));
        assert_eq!(fs::read_to_string(fixture.0.join("legacy.yaml"))?, YAML);
        assert!(!fixture.0.join("Lactive").exists());
        Ok(())
    }

    #[tokio::test]
    async fn reads_active_profile_workspace_without_rewriting_it() -> Result<()> {
        let fixture = Fixture::new()?;
        fixture.write("Lactive/config.yaml")?;
        let mapping = read_profile_mapping(&fixture.0, "Lactive", "Lactive/config.yaml").await?;
        assert_eq!(mapping.get("mode").and_then(serde_yaml_ng::Value::as_str), Some("rule"));
        assert_eq!(fs::read_to_string(fixture.0.join("Lactive/config.yaml"))?, YAML);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_a_different_profile_workspace() -> Result<()> {
        let fixture = Fixture::new()?;
        fixture.write("Lother/config.yaml")?;
        let result = read_profile_mapping(&fixture.0, "Lactive", "Lother/config.yaml").await;
        let error = result.expect_err("must not read another profile's workspace");
        assert_eq!(
            error.to_string(),
            "profile workspace file does not match the active profile"
        );
        assert!(!fixture.0.join("Lactive").exists());
        Ok(())
    }

    fn selected_profile(file: &str) -> IProfiles {
        IProfiles {
            current: Some("Lactive".into()),
            items: Some(vec![crate::config::PrfItem {
                uid: Some("Lactive".into()),
                file: Some(file.into()),
                ..Default::default()
            }]),
        }
    }

    #[test]
    fn reports_no_selection_without_a_profiles_directory() {
        assert_eq!(
            inspect_active_profile_storage(&IProfiles::default(), None),
            ActiveProfileStorage::NoSelection
        );
    }

    #[test]
    fn reports_legacy_file_without_reading_its_contents() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::write(fixture.0.join("legacy.yaml"), b"not valid YAML: [")?;
        assert_eq!(
            inspect_active_profile_storage(&selected_profile("legacy.yaml"), Some(&fixture.0)),
            ActiveProfileStorage::LegacyFile
        );
        Ok(())
    }

    #[test]
    fn reports_only_owned_existing_workspace_as_available() -> Result<()> {
        let fixture = Fixture::new()?;
        fixture.write("Lactive/config.yaml")?;
        fixture.write("Lother/config.yaml")?;
        assert_eq!(
            inspect_active_profile_storage(&selected_profile("Lactive/config.yaml"), Some(&fixture.0)),
            ActiveProfileStorage::WorkspaceFile
        );
        assert_eq!(
            inspect_active_profile_storage(&selected_profile("Lother/config.yaml"), Some(&fixture.0)),
            ActiveProfileStorage::Unavailable
        );
        assert_eq!(
            inspect_active_profile_storage(&selected_profile("missing.yaml"), Some(&fixture.0)),
            ActiveProfileStorage::Unavailable
        );
        Ok(())
    }
}
