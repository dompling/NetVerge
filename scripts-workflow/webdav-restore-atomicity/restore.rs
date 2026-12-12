
#[cfg(all(test, windows, feature = "netverge-windows-test"))]
mod offline_webdav_restore {
    use super::{RestoreSource, restore_backup_archive};
    use crate::{config::{Config, profiles::PROFILE_WRITE_LOCK}, utils::dirs};
    use anyhow::{Context as _, Result, ensure};
    use std::{
        collections::BTreeMap, env, fs, io::Write as _, os::windows::fs::OpenOptionsExt as _,
        path::{Path, PathBuf}, time::Duration,
    };
    use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

    const OLD: [(&str, &[u8]); 4] = [
        ("config.yaml", b"mode: direct\n"),
        ("verge.yaml", b"language: fr\nenable_system_proxy: false\nenable_tun_mode: false\n"),
        ("profiles/plain.yaml", b"name: old\n"),
        ("profiles.yaml", b"items: []\n"),
    ];
    const ZIP: [(&str, &[u8]); 7] = [
        ("config.yaml", b"mode: rule\n"),
        ("verge.yaml", b"language: en\nenable_system_proxy: false\nenable_tun_mode: false\n"),
        ("profiles/plain.yaml", b"name: restored\n"),
        ("dns_config.yaml", b"enable: false\n"),
        ("profiles/Lsaved/config.yaml", b"mode: rule\n"),
        ("profiles/Lsaved/notes/sample.txt", b"fixture only\n"),
        ("profiles.yaml", b"current: Lsaved\nitems: []\n"),
    ];

    struct OwnedHome(PathBuf);
    impl Drop for OwnedHome {
        fn drop(&mut self) {
            // Only the two synthetic replacement files can have the read-only bit set.
            for (name, _) in &ZIP[..2] {
                let path = self.0.join(name);
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if meta.is_file() && meta.permissions().readonly() {
                        let mut permissions = meta.permissions();
                        permissions.set_readonly(false);
                        let _ = fs::set_permissions(&path, permissions);
                    }
                }
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_zip(path: &Path, readonly: bool, retry: bool) -> Result<()> {
        let mut zip = ZipWriter::new(fs::File::create_new(path)?);
        for (i, (name, bytes)) in ZIP.iter().copied().enumerate() {
            let mode = if readonly && i < 2 { 0o444 } else { 0o644 };
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                // Preserve Unix 0444 on a Windows writer instead of mapping through DOS attributes.
                .system(zip::System::Unix)
                .unix_permissions(mode);
            zip.start_file(name, options)?;
            if retry { zip.write_all(b"attempt: second\n")?; } else { zip.write_all(bytes)?; }
        }
        drop(zip.finish()?);
        let mut input = ZipArchive::new(fs::File::open(path)?)?;
        ensure!(input.len() == ZIP.len());
        for (i, (expected, _)) in ZIP.iter().copied().enumerate() {
            let entry = input.by_index(i)?;
            ensure!(entry.name()?.to_string() == expected);
            ensure!((entry.unix_mode().context("missing file mode")? & 0o222 == 0) == (readonly && i < 2));
        }
        Ok(())
    }

    // Include every directory, file's exact bytes and read-only bit, not only the locked target.
    type Snapshot = BTreeMap<PathBuf, Option<(Vec<u8>, bool)>>;
    fn snapshot(home: &Path) -> Result<Snapshot> {
        let mut entries = Snapshot::new();
        let mut dirs = vec![home.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    entries.insert(path.clone(), None);
                    dirs.push(path);
                } else {
                    ensure!(kind.is_file());
                    let bytes = fs::read(&path)?;
                    entries.insert(path, Some((bytes, entry.metadata()?.permissions().readonly())));
                }
            }
        }
        Ok(entries)
    }

    fn stages(home: &Path) -> Result<Vec<PathBuf>> {
        let mut result = Vec::new();
        for entry in fs::read_dir(home)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(".nvtmp-restore-") {
                ensure!(entry.file_type()?.is_dir());
                result.push(entry.path());
            }
        }
        Ok(result)
    }

    fn os_code(err: &anyhow::Error) -> Option<i32> {
        err.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error)
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Case { Success, Rollback, Preserve }

    async fn exercise(case: Case) -> Result<()> {
        ensure!(env::var("RUNNER_ENVIRONMENT")? == "github-hosted");
        ensure!(env::var("NETVERGE_TEST_DISPOSABLE")? == "yes");
        ensure!(env::var("GITHUB_REPOSITORY")? == "dompling/NetVerge");
        ensure!(env::var("GITHUB_REF")? == "refs/heads/test/windows-webdav-backup-restore-atomicity");
        ensure!(env::var_os("NETVERGE_MITM_ROUTE_DEV_CONFIG").is_none());
        ensure!(dirs::APP_ID == "io.github.dompling.netverge.mitm-test");
        let home = dirs::app_home_dir()?;
        ensure!(home == PathBuf::from(env::var("APPDATA")?).join(dirs::APP_ID));
        ensure!(!home.try_exists()?);
        fs::create_dir(&home)?;
        let fixture = OwnedHome(home.clone());
        fs::create_dir(home.join("profiles"))?;
        for (name, bytes) in OLD { fs::write(home.join(name), bytes)?; }
        let sentinel = home.join("unchanged.local");
        fs::write(&sentinel, b"unrelated")?;
        let archive = home.join("offline-download.zip");
        write_zip(&archive, case == Case::Preserve, false)?;
        let original_zip = fs::read(&archive)?;
        let retry = home.join("offline-retry.zip");
        if case == Case::Preserve { write_zip(&retry, false, true)?; }
        let draft = Config::verge().await;
        ensure!(draft.latest_arc().language.as_deref() == Some("fr"));
        let before = snapshot(&home)?;

        // At the pinned product revision, post-extraction finalization must acquire
        // both locks. Never spawn the restore future or release either gate early.
        let profile_guard = PROFILE_WRITE_LOCK.lock().await;
        let config_guard = Config::lock_config_write().await;
        if case == Case::Success {
            let mut request = Box::pin(restore_backup_archive(archive.clone(), RestoreSource::WebDav));
            let observer = async {
                loop {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    if ZIP.iter().all(|(name, bytes)| {
                        fs::read(home.join(name)).is_ok_and(|v| v.as_slice() == *bytes)
                    }) && fs::OpenOptions::new().read(true).share_mode(0).open(&archive).is_ok() {
                        break;
                    }
                }
            };
            tokio::select! {
                biased;
                _ = &mut request => anyhow::bail!("restore finished before locked file-phase observation"),
                observed = tokio::time::timeout(Duration::from_secs(30), observer) => observed?,
            }
            drop(request);
            ensure!(stages(&home)?.is_empty());
            ensure!(home.join("profiles/Lsaved/notes").is_dir());
            for (name, bytes) in ZIP { ensure!(fs::read(home.join(name))?.as_slice() == bytes); }
            println!("PASS: WebDav file phase: exact=7/7 replaced=4 recreated=3 nested_directory=true staging=0");
        } else {
            // Only our own final target is held. A normal ZIP permits full compensation;
            // read-only replacement entries in the other ZIP also block reverse rename.
            let busy = fs::OpenOptions::new().read(true).share_mode(0).open(home.join("profiles.yaml"))?;
            let result = tokio::time::timeout(
                Duration::from_secs(30),
                restore_backup_archive(archive.clone(), RestoreSource::WebDav),
            ).await?;
            drop(busy);
            let err = result.err().context("expected sharing violation at final entry")?;
            ensure!(os_code(&err) == Some(32), "unexpected primary failure: {err:#}");
            let retained = stages(&home)?;
            if case == Case::Rollback {
                ensure!(!err.to_string().contains("rollback incomplete"));
                ensure!(retained.is_empty());
                ensure!(snapshot(&home)? == before, "whole home differs after rollback");
                println!("PASS: WebDav late failure: publish_error=32 changed=0/4 created=0/3 new_directories=0 staging=0 whole_home_unchanged=true");
            } else {
                let message = err.to_string();
                ensure!(message.contains("restore rollback incomplete") && message.contains("os error 5)"),
                    "expected Windows rollback refusal: {err:#}");
                ensure!(retained.len() == 1 && message.ends_with(&retained[0].display().to_string()));
                for i in 0..2 {
                    ensure!(fs::read(retained[0].join(i.to_string()))?.as_slice() == OLD[i].1);
                    let target = home.join(ZIP[i].0);
                    ensure!(fs::read(&target)?.as_slice() == ZIP[i].1 && target.metadata()?.permissions().readonly());
                }
                for (name, bytes) in &OLD[2..] { ensure!(fs::read(home.join(name))?.as_slice() == *bytes); }
                ensure!(!home.join("dns_config.yaml").try_exists()?);
                ensure!(!home.join("profiles/Lsaved").try_exists()?);
                let preserved = snapshot(&home)?;
                let second = tokio::time::timeout(
                    Duration::from_secs(30),
                    restore_backup_archive(retry, RestoreSource::WebDav),
                ).await?;
                let retry_err = second.err().context("retry unexpectedly wrote to read-only target")?;
                ensure!(os_code(&retry_err) == Some(5), "unexpected retry error: {retry_err:#}");
                ensure!(stages(&home)? == retained && snapshot(&home)? == preserved);
                println!("PASS: WebDav incomplete rollback: publish_error=32 rollback_error=5 originals_byte_exact=2/2 retained_staging=1 retry_error=5 whole_home_unchanged_on_retry=true");
            }
        }
        ensure!(PROFILE_WRITE_LOCK.try_lock().is_err() && Config::try_lock_config_write().is_err());
        ensure!(draft.latest_arc().language.as_deref() == Some("fr"));
        ensure!(fs::read(&archive)? == original_zip && fs::read(&sentinel)? == b"unrelated");
        drop(config_guard);
        drop(profile_guard);
        drop(fixture);
        ensure!(!home.try_exists()?);
        println!("PASS: source=WebDav synthetic_zip=true network=false runtime_apply=false fixture_removed=true");
        Ok(())
    }

    #[tokio::test]
    async fn success() -> Result<()> { exercise(Case::Success).await }
    #[tokio::test]
    async fn rollback() -> Result<()> { exercise(Case::Rollback).await }
    #[tokio::test]
    async fn preserve() -> Result<()> { exercise(Case::Preserve).await }
}
