
#[cfg(all(test, windows, feature = "netverge-windows-test"))]
mod netverge_local_restore_atomicity {
    use crate::{cmd::backup, config::{Config, profiles::PROFILE_WRITE_LOCK}, utils::dirs};
    use anyhow::{ensure, Result};
    use std::{env, fs, os::windows::fs::OpenOptionsExt, path::PathBuf, time::Duration};

    struct OwnedFixture(PathBuf);
    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn local_restore_late_failure() -> Result<()> {
        ensure!(env::var("RUNNER_ENVIRONMENT")? == "github-hosted");
        ensure!(env::var("NETVERGE_TEST_DISPOSABLE")? == "yes");
        ensure!(env::var("GITHUB_REPOSITORY")? == "dompling/NetVerge");
        ensure!(env::var("GITHUB_REF")? == "refs/heads/test/windows-local-backup-archive");
        ensure!(env::var_os("NETVERGE_MITM_ROUTE_DEV_CONFIG").is_none());
        ensure!(dirs::APP_ID == "io.github.dompling.netverge.mitm-test");
        let home = dirs::app_home_dir()?;
        ensure!(home == PathBuf::from(env::var("APPDATA")?).join(dirs::APP_ID));
        ensure!(!home.try_exists()?);
        fs::create_dir(&home)?;
        let guard = OwnedFixture(home.clone());
        let profiles = dirs::app_profiles_dir()?;
        let backup_dir = dirs::local_backup_dir()?;
        ensure!(backup_dir.parent() == Some(home.as_path()));
        ensure!(profiles == home.join("profiles"));
        let expected: [(&str, &[u8]); 7] = [
            ("profiles/plain.yaml", b"name: saved\n"),
            ("profiles/Lsample/config.yaml", b"mode: rule\n"),
            ("profiles/Lsample/notes/sample.txt", b"recovered synthetic note\n"),
            ("config.yaml", b"mode: rule\n"),
            ("verge.yaml", b"language: en\n"),
            ("dns_config.yaml", b"enable: false\n"),
            ("profiles.yaml", b"current: Lsample\nitems: []\n"),
        ];
        fs::create_dir_all(profiles.join("Lsample").join("notes"))?;
        for (path, bytes) in expected {
            fs::write(home.join(path), bytes)?;
        }
        // Native backup creation here supplies the recovery input; no upload or WebDAV.
        backup::create_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let files = backup::list_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        ensure!(files.len() == 1);
        let name = files[0].filename.as_str().to_owned();
        let archive = backup_dir.join(&name);
        ensure!(archive.parent() == Some(backup_dir.as_path()));
        let initial_zip = fs::read(&archive)?;
        for (path, _) in expected {
            fs::remove_file(home.join(path))?;
        }
        fs::remove_dir(profiles.join("Lsample").join("notes"))?;
        let newer: [(&str, &[u8]); 4] = [
            ("config.yaml", b"mode: direct\n"),
            ("verge.yaml", b"language: fr\n"),
            ("profiles.yaml", b"items: []\n"),
            ("profiles/plain.yaml", b"name: newer\n"),
        ];
        for (path, bytes) in newer {
            fs::write(home.join(path), bytes)?;
        }
        let sentinel = home.join("keep.local");
        fs::write(&sentinel, b"unrelated local state")?;
        let draft = Config::verge().await;
        ensure!(draft.latest_arc().language.as_deref() == Some("fr"));
        // The archive is produced by the unmodified product, not by this test.
        let mut zipped = zip::ZipArchive::new(fs::File::open(&archive)?)?;
        let last = zipped.len() - 1;
        ensure!(zipped.by_index(last)?.name()?.to_string() == "profiles.yaml");
        drop(zipped);
        let target = home.join("profiles.yaml");
        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(&target)?;
        let denied = fs::OpenOptions::new().write(true).open(&target).err();
        ensure!(denied.as_ref().and_then(std::io::Error::raw_os_error) == Some(32));
        println!("PASS: valid product archive; final ordinary file is busy (Windows sharing violation 32)");

        // No runtime finalization can run even if the expected I/O failure never
        // happens: both locks are kept until the timed command future is dropped.
        let profile_guard = PROFILE_WRITE_LOCK.lock().await;
        let config_guard = Config::lock_config_write().await;
        let outcome = tokio::time::timeout(
            Duration::from_secs(45), super::restore_local_backup(name.into())
        ).await;
        drop(lock);
        let Err(err) = outcome? else { anyhow::bail!("expected a write failure") };
        let sharing = err.chain().any(|e| {
            e.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error) == Some(32)
                || e.to_string().contains("os error 32")
        });
        ensure!(PROFILE_WRITE_LOCK.try_lock().is_err());
        ensure!(Config::try_lock_config_write().is_err());
        ensure!(draft.latest_arc().language.as_deref() == Some("fr"));
        ensure!(fs::read(&archive)? == initial_zip);
        ensure!(fs::read(&sentinel)?.as_slice() == b"unrelated local state");
        ensure!(fs::read(&target)?.as_slice() == b"items: []\n");
        let mut modified = 0usize;
        for (path, bytes) in newer {
            if fs::read(home.join(path))?.as_slice() != bytes { modified += 1; }
        }
        let mut created = 0usize;
        for path in ["dns_config.yaml", "profiles/Lsample/config.yaml", "profiles/Lsample/notes/sample.txt"] {
            if home.join(path).try_exists()? { created += 1; }
        }
        let new_dir = profiles.join("Lsample").join("notes").try_exists()?;
        println!("RESULT: restore_error=true sharing_violation={sharing} original_files_changed={modified}/4 missing_files_created={created}/3 missing_directory_created={new_dir}");
        println!("PASS: locked file, archive, unrelated state and memory unchanged; no runtime finalization");
        // Check the product home before OwnedFixture can remove any evidence.
        let mut leftovers = 0usize;
        for entry in fs::read_dir(&home)? {
            if entry?.file_name().to_string_lossy().starts_with(".nvtmp-restore-") {
                leftovers += 1;
            }
        }
        ensure!(leftovers == 0, "found {leftovers} restore staging entries after compensated local restore failure");
        println!("PASS: compensated local restore failure; .nvtmp-restore-* entries before fixture teardown={leftovers}");
        drop(config_guard);
        drop(profile_guard);
        drop(guard);
        ensure!(!home.try_exists()?);
        println!("PASS: disposable restore identity, locked fixture and synthetic backups removed");
        ensure!(sharing, "restore did not report the expected Windows sharing violation");
        ensure!(modified == 0 && created == 0 && !new_dir, "partial disk write remained after restore failure");
        println!("PASS: entire pre-restore disk state preserved after late write failure");
        Ok(())
    }
}
